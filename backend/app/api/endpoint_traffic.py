"""Bandwidth dashboards built only from endpoint agent telemetry (no estimates, no synthetic data).

Totals come from counted (physical) interfaces. Category figures come from the agents' route-aware
classification; ``unclassified`` is what an agent measured on its interfaces but could not attribute,
so internet + lan + vpn + localhost + multicast + unclassified reconciles with the total within the
documented boundary. Application figures are a separate view and are never added to totals.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import get_session
from ..models import User
from ..security import require_viewer
from ..services.settings_store import get_section
from .common import TimeRange, csv_response

router = APIRouter(prefix="/api/endpoint-traffic", tags=["endpoint traffic"])

SCOPES = ("total", "internet", "lan", "vpn", "localhost", "multicast", "unclassified")


def pick_granularity(start: datetime, end: datetime) -> str:
    span = (end - start).total_seconds()
    if span <= 6 * 3600:
        return "1m"
    if span <= 3 * 86400:
        return "5m"
    if span <= 60 * 86400:
        return "1h"
    return "1d"


async def _tz(db: AsyncSession) -> ZoneInfo:
    return ZoneInfo((await get_section(db, "agents")).get("report_timezone") or "UTC")


async def _usage(db: AsyncSession, start: datetime, end: datetime, agent_id: int | None = None) -> dict[tuple[int, str], tuple[int, int]]:
    """Bytes per (agent, scope) in [start, end) from the finest rollup that is still retained for that span."""
    gran = "1m" if (datetime.now(timezone.utc) - start) <= timedelta(days=29) else "1h"
    if (end - start) >= timedelta(days=2) and start.minute == 0 and start.second == 0:
        gran = "1h"
    sql = f"""SELECT agent_id, scope, sum(rx_bytes), sum(tx_bytes) FROM endpoint_usage_rollups
              WHERE granularity = :g AND bucket >= :s AND bucket < :e {'AND agent_id = :a' if agent_id else ''} GROUP BY 1, 2"""
    rows = (await db.execute(text(sql), {"g": gran, "s": start, "e": end, "a": agent_id})).all()
    return {(r[0], r[1]): (int(r[2] or 0), int(r[3] or 0)) for r in rows}


def _sum(u: dict, scope: str, agent_id: int | None = None) -> dict:
    rx = sum(v[0] for (a, s), v in u.items() if s == scope and (agent_id is None or a == agent_id))
    tx = sum(v[1] for (a, s), v in u.items() if s == scope and (agent_id is None or a == agent_id))
    return {"rx_bytes": rx, "tx_bytes": tx, "total_bytes": rx + tx}


async def _period_starts(db: AsyncSession) -> tuple[datetime, datetime]:
    tz = await _tz(db)
    now = datetime.now(tz)
    day = now.replace(hour=0, minute=0, second=0, microsecond=0)
    month = day.replace(day=1)
    return day.astimezone(timezone.utc), month.astimezone(timezone.utc)


async def _current_rates(db: AsyncSession, window_s: int = 120) -> dict:
    """Recent rates from the newest raw samples (bytes over the summed sample intervals of the last ``window_s`` seconds).

    Agents upload in batches (every 30 s by default), so the window must be longer than the upload interval.
    """
    since = datetime.now(timezone.utc) - timedelta(seconds=window_s)
    tot = (await db.execute(text("""SELECT agent_id, sum(rx) * 8 / sum(iv), sum(tx) * 8 / sum(iv) FROM (
                                       SELECT agent_id, ts, sum(rx_bytes) rx, sum(tx_bytes) tx, max(interval_s) iv FROM endpoint_traffic_samples
                                       WHERE counted AND ts >= :s GROUP BY 1, 2) x GROUP BY 1"""), {"s": since})).all()
    cats = (await db.execute(text("""SELECT category, sum(r), sum(t) FROM (
                                        SELECT agent_id, category, sum(rx_bytes) * 8 / sum(interval_s) r, sum(tx_bytes) * 8 / sum(interval_s) t
                                        FROM endpoint_category_samples WHERE ts >= :s GROUP BY 1, 2) x GROUP BY 1"""), {"s": since})).all()
    return {"agents": {r[0]: (float(r[1] or 0), float(r[2] or 0)) for r in tot}, "categories": {r[0]: (float(r[1] or 0), float(r[2] or 0)) for r in cats}}


@router.get("/overview")
async def overview(_: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    cfg = await get_section(db, "agents")
    day, month = await _period_starts(db)
    now = datetime.now(timezone.utc)
    agents = (await db.execute(text("SELECT id, last_heartbeat, last_metrics_at FROM endpoint_agents WHERE status = 'active'"))).all()
    online = [a for a in agents if a[1] and (now - a[1]).total_seconds() <= cfg["offline_after_s"]]
    reporting = [a for a in agents if a[2] and (now - a[2]).total_seconds() <= max(300, cfg["idle_upload_interval_s"] * 2)]
    rates = await _current_rates(db)
    today, mon = await _usage(db, day, now + timedelta(minutes=1)), await _usage(db, month, now + timedelta(minutes=1))
    cat_now = rates["categories"]
    return {
        "has_data": bool(today) or bool(rates["agents"]),
        "current": {"rx_bps": sum(v[0] for v in rates["agents"].values()), "tx_bps": sum(v[1] for v in rates["agents"].values())},
        "today": {s: _sum(today, s) for s in SCOPES}, "month": {s: _sum(mon, s) for s in SCOPES},
        "internet_now": {"rx_bps": cat_now.get("internet", (0, 0))[0], "tx_bps": cat_now.get("internet", (0, 0))[1]},
        "lan_now": {"rx_bps": cat_now.get("lan", (0, 0))[0], "tx_bps": cat_now.get("lan", (0, 0))[1]},
        "vpn_now": {"rx_bps": cat_now.get("vpn", (0, 0))[0], "tx_bps": cat_now.get("vpn", (0, 0))[1]},
        "agents": {"enrolled": len(agents), "online": len(online), "offline": len(agents) - len(online), "reporting": len(reporting)},
        "period": {"day_start": day, "month_start": month, "timezone": cfg.get("report_timezone") or "UTC"},
        "boundary": "Totals are physical uplink interfaces (Ethernet, Wi-Fi, cellular) measured on each endpoint. Loopback, virtual and VPN "
                    "tunnel interfaces are excluded from totals; VPN traffic is shown as its own category.",
    }


@router.get("/devices")
async def devices(tr: TimeRange = Depends(), _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    cfg = await get_section(db, "agents")
    now = datetime.now(timezone.utc)
    u = await _usage(db, tr.start, tr.end)
    rates = (await _current_rates(db))["agents"]
    apps = (await db.execute(text("""SELECT agent_id, app_name, sum(rx_bytes + tx_bytes) b FROM endpoint_app_rollups
                                      WHERE granularity = :g AND bucket >= :s AND bucket < :e AND app_name <> '(unattributed)'
                                      GROUP BY 1, 2 ORDER BY 3 DESC"""), {"g": pick_granularity(tr.start, tr.end), "s": tr.start, "e": tr.end})).all()
    top: dict[int, list] = {}
    for a, name, b in apps:
        if len(top.setdefault(a, [])) < 3:
            top[a].append({"app": name, "bytes": int(b)})
    rows = (await db.execute(text("""SELECT a.id, a.hostname, a.platform, a.os_name, a.os_version, a.primary_ip, a.primary_mac, a.agent_version,
                                            a.last_heartbeat, a.last_metrics_at, a.status, a.device_id, d.name,
                                            (SELECT string_agg(name, ', ') FROM endpoint_interfaces i WHERE i.agent_id = a.id AND i.counted AND i.state = 'up')
                                     FROM endpoint_agents a LEFT JOIN devices d ON d.id = a.device_id ORDER BY a.hostname"""))).all()
    out = []
    for r in rows:
        aid = r[0]
        state = "revoked" if r[10] == "revoked" else ("pending" if not r[8] else ("online" if (now - r[8]).total_seconds() <= cfg["offline_after_s"] else "offline"))
        out.append({"agent_id": aid, "hostname": r[1], "platform": r[2], "os": " ".join(x for x in (r[3], r[4]) if x), "ip": r[5], "mac": r[6],
                    "agent_version": r[7], "last_heartbeat": r[8], "last_metrics_at": r[9], "state": state, "device_id": r[11], "device_name": r[12],
                    "interfaces": r[13], "current": {"rx_bps": rates.get(aid, (0, 0))[0], "tx_bps": rates.get(aid, (0, 0))[1]},
                    **{s: _sum(u, s, aid) for s in SCOPES}, "top_apps": top.get(aid, [])})
    return out


@router.get("/devices/{agent_id}/series")
async def device_series(agent_id: int, scopes: str = "total,internet,lan,vpn,unclassified", tr: TimeRange = Depends(),
                        _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    return await _series(db, tr, agent_id, [s for s in scopes.split(",") if s in SCOPES])


@router.get("/series")
async def all_series(scopes: str = "total,internet,lan,vpn", tr: TimeRange = Depends(), _: User = Depends(require_viewer),
                     db: AsyncSession = Depends(get_session)):
    return await _series(db, tr, None, [s for s in scopes.split(",") if s in SCOPES])


async def _series(db: AsyncSession, tr: TimeRange, agent_id: int | None, scopes: list[str]) -> dict:
    gran = pick_granularity(tr.start, tr.end)
    secs = {"1m": 60, "5m": 300, "1h": 3600, "1d": 86400}[gran]
    rows = (await db.execute(text(f"""SELECT bucket, scope, sum(rx_bytes), sum(tx_bytes), max(peak_rx_bps), max(peak_tx_bps) FROM endpoint_usage_rollups
                                      WHERE granularity = :g AND bucket >= :s AND bucket <= :e AND scope = ANY(:sc) {'AND agent_id = :a' if agent_id else ''}
                                      GROUP BY 1, 2 ORDER BY 1"""), {"g": gran, "s": tr.start, "e": tr.end, "sc": scopes, "a": agent_id})).all()
    series: dict[str, list] = {s: [] for s in scopes}
    for b, sc, rx, tx, prx, ptx in rows:
        series[sc].append({"ts": b, "rx_bps": int(rx or 0) * 8 / secs, "tx_bps": int(tx or 0) * 8 / secs, "rx_bytes": int(rx or 0), "tx_bytes": int(tx or 0),
                           "peak_rx_bps": prx if agent_id else None, "peak_tx_bps": ptx if agent_id else None})
    return {"granularity": gran, "bucket_s": secs, "series": series}


@router.get("/applications")
async def applications(agent_id: int | None = None, category: str | None = None, limit: int = Query(200, le=2000), tr: TimeRange = Depends(),
                       _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    gran = pick_granularity(tr.start, tr.end)
    where = ["r.granularity = :g", "r.bucket >= :s", "r.bucket < :e"]
    p: dict = {"g": gran, "s": tr.start, "e": tr.end, "l": limit}
    if agent_id:
        where.append("r.agent_id = :a")
        p["a"] = agent_id
    if category:
        where.append("r.category = :c")
        p["c"] = category
    rows = (await db.execute(text(f"""
        SELECT r.agent_id, a.hostname, r.app_name, string_agg(DISTINCT r.protocol, ','), sum(r.rx_bytes), sum(r.tx_bytes),
               sum(r.rx_bytes + r.tx_bytes) FILTER (WHERE r.category = 'internet'), sum(r.rx_bytes + r.tx_bytes) FILTER (WHERE r.category = 'lan'),
               sum(r.rx_bytes + r.tx_bytes) FILTER (WHERE r.category = 'vpn')
        FROM endpoint_app_rollups r JOIN endpoint_agents a ON a.id = r.agent_id WHERE {' AND '.join(where)}
        GROUP BY 1, 2, 3 ORDER BY sum(r.rx_bytes + r.tx_bytes) DESC LIMIT :l"""), p)).all()
    # details (executable path, destinations, source, confidence) from the raw window when it is still retained
    flt = "ts >= :s AND ts < :e" + (" AND agent_id = :a" if agent_id else "")
    detail = (await db.execute(text(f"""
        WITH d AS (SELECT agent_id, app_name, top_remote, sum(rx_bytes + tx_bytes) b FROM endpoint_app_traffic
                   WHERE {flt} AND top_remote IS NOT NULL GROUP BY 1, 2, 3),
             dest AS (SELECT agent_id, app_name, (array_agg(top_remote ORDER BY b DESC))[1:3] tops FROM d GROUP BY 1, 2)
        SELECT t.agent_id, t.app_name, max(t.exe_path), min(dest.tops), string_agg(DISTINCT t.source, ','), string_agg(DISTINCT t.confidence, ',')
        FROM endpoint_app_traffic t LEFT JOIN dest ON dest.agent_id = t.agent_id AND dest.app_name = t.app_name
        WHERE {flt.replace('ts', 't.ts').replace('agent_id', 't.agent_id')} GROUP BY 1, 2"""), p)).all()
    det = {(d[0], d[1]): d for d in detail}
    out = []
    for r in rows:
        d = det.get((r[0], r[2]))
        out.append({"agent_id": r[0], "hostname": r[1], "app": r[2], "protocols": r[3], "rx_bytes": int(r[4] or 0), "tx_bytes": int(r[5] or 0),
                    "total_bytes": int((r[4] or 0) + (r[5] or 0)), "internet_bytes": int(r[6] or 0), "lan_bytes": int(r[7] or 0), "vpn_bytes": int(r[8] or 0),
                    "exe_path": d[2] if d else None, "destinations": d[3] if d else None, "sources": d[4] if d else None, "confidence": d[5] if d else None,
                    "unattributed": r[2] == "(unattributed)"})
    return {"granularity": gran, "rows": out,
            "note": "Application bytes are measured per socket/process by the agent and are a separate view: they are not added to interface totals. "
                    "Traffic the agent could not attribute to a process is listed as (unattributed)."}


@router.get("/top")
async def top(kind: str = "devices", limit: int = Query(10, le=100), tr: TimeRange = Depends(), _: User = Depends(require_viewer),
              db: AsyncSession = Depends(get_session)):
    u = await _usage(db, tr.start, tr.end)
    names = dict((await db.execute(text("SELECT id, hostname FROM endpoint_agents"))).all())
    if kind in ("devices", "upload", "download", "internet", "lan"):
        scope = "internet" if kind == "internet" else "lan" if kind == "lan" else "total"
        rows = [{"agent_id": a, "hostname": names.get(a), "rx_bytes": v[0], "tx_bytes": v[1], "total_bytes": v[0] + v[1]} for (a, s), v in u.items() if s == scope]
        key = {"upload": "tx_bytes", "download": "rx_bytes"}.get(kind, "total_bytes")
        return sorted(rows, key=lambda r: -r[key])[:limit]
    if kind == "apps":
        return (await applications(None, None, limit, tr, _, db))["rows"]
    raise HTTPException(400, "kind must be devices, upload, download, internet, lan or apps")


@router.get("/usage")
async def usage(period: str = "daily", count: int = Query(30, ge=1, le=730), agent_id: int | None = None, _: User = Depends(require_viewer),
                db: AsyncSession = Depends(get_session)):
    """Daily (from 1d rollups, report time zone) or monthly consumption per scope."""
    tz = (await get_section(db, "agents")).get("report_timezone") or "UTC"
    if period not in ("daily", "monthly"):
        raise HTTPException(400, "period must be daily or monthly")
    since = datetime.now(timezone.utc) - timedelta(days=count if period == "daily" else count * 31)
    trunc = "day" if period == "daily" else "month"
    rows = (await db.execute(text(f"""SELECT date_trunc('{trunc}', bucket AT TIME ZONE :tz) p, scope, sum(rx_bytes), sum(tx_bytes)
                                      FROM endpoint_usage_rollups WHERE granularity = '1d' AND bucket >= :s {'AND agent_id = :a' if agent_id else ''}
                                      GROUP BY 1, 2 ORDER BY 1"""), {"tz": tz, "s": since, "a": agent_id})).all()
    periods: dict[str, dict] = {}
    for p, scope, rx, tx in rows:
        k = p.date().isoformat() if period == "daily" else p.strftime("%Y-%m")
        periods.setdefault(k, {"period": k})[scope] = {"rx_bytes": int(rx or 0), "tx_bytes": int(tx or 0)}
    return {"timezone": tz, "rows": list(periods.values())}


@router.get("/interfaces")
async def interfaces(agent_id: int | None = None, _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    rows = (await db.execute(text(f"""
        SELECT i.agent_id, a.hostname, i.name, i.description, i.if_type, i.counted, i.state, i.speed_mbps, i.mac, i.addresses, i.is_default_route, i.updated_at,
               s.rx_bytes * 8 / s.interval_s, s.tx_bytes * 8 / s.interval_s, s.ts
        FROM endpoint_interfaces i JOIN endpoint_agents a ON a.id = i.agent_id
        LEFT JOIN LATERAL (SELECT * FROM endpoint_traffic_samples t WHERE t.agent_id = i.agent_id AND t.interface = i.name
                           AND t.ts > now() - interval '10 minutes' ORDER BY ts DESC LIMIT 1) s ON true
        WHERE a.status = 'active' {'AND i.agent_id = :a' if agent_id else ''} ORDER BY a.hostname, i.counted DESC, i.name"""), {"a": agent_id})).all()
    out = []
    for r in rows:
        util = None
        if r[7] and r[12] is not None:
            util = max(r[12], r[13]) / (r[7] * 1e6) * 100
        out.append({"agent_id": r[0], "hostname": r[1], "name": r[2], "description": r[3], "if_type": r[4], "counted": r[5], "state": r[6],
                    "speed_mbps": r[7], "mac": r[8], "addresses": r[9], "is_default_route": r[10], "updated_at": r[11],
                    "rx_bps": r[12], "tx_bps": r[13], "sample_ts": r[14], "utilization_pct": util})
    return out


@router.get("/peaks")
async def peaks(tr: TimeRange = Depends(), _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    rows = (await db.execute(text("""SELECT agent_id, max(peak_rx_bps), max(peak_tx_bps) FROM endpoint_usage_rollups
                                     WHERE granularity = :g AND scope = 'total' AND bucket >= :s AND bucket < :e GROUP BY 1"""),
                             {"g": pick_granularity(tr.start, tr.end), "s": tr.start, "e": tr.end})).all()
    return {r[0]: {"peak_rx_bps": r[1], "peak_tx_bps": r[2]} for r in rows}


@router.get("/report.csv")
async def report_csv(kind: str = "devices", tr: TimeRange = Depends(), user: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    if kind == "devices":
        rows = await devices(tr, user, db)
        flat = [{"hostname": r["hostname"], "ip": r["ip"], "mac": r["mac"], "os": r["os"], "state": r["state"],
                 **{f"{s}_{d}": r[s][f"{d}_bytes"] for s in SCOPES for d in ("rx", "tx")}} for r in rows]
        return csv_response(flat, f"nextrace-endpoint-devices-{tr.start:%Y%m%d}-{tr.end:%Y%m%d}.csv")
    if kind == "apps":
        rows = (await applications(None, None, 2000, tr, user, db))["rows"]
        return csv_response([{k: v for k, v in r.items() if k != "destinations"} for r in rows], f"nextrace-endpoint-apps-{tr.start:%Y%m%d}.csv")
    if kind == "daily":
        rows = (await usage("daily", 90, None, user, db))["rows"]
        flat = [{"day": r["period"], **{f"{s}_{d}": (r.get(s) or {}).get(f"{d}_bytes", 0) for s in SCOPES for d in ("rx", "tx")}} for r in rows]
        return csv_response(flat, "nextrace-endpoint-daily.csv")
    raise HTTPException(400, "kind must be devices, apps or daily")
