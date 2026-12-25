"""Device heartbeat checks, status state machine, outages and availability math."""
from __future__ import annotations

import ipaddress
import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy import and_, func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import Device, DeviceHistory, HeartbeatSample, Outage
from . import diagnostics
from .alerting import emit_event, raise_alert, resolve_alert

log = logging.getLogger("nextrace.heartbeat")


@dataclass
class CheckResult:
    result: str  # up | down | error
    latency_ms: float | None = None
    min_ms: float | None = None
    max_ms: float | None = None
    loss_pct: float | None = None
    error: str | None = None


def _url(device: Device) -> str:
    scheme = device.monitor_method
    host = device.ip
    try:
        if ipaddress.ip_address(host).version == 6:
            host = f"[{host}]"
    except ValueError:
        pass
    port = device.monitor_port
    default = 443 if scheme == "https" else 80
    path = device.monitor_path or "/"
    if not path.startswith("/"):
        path = "/" + path
    return f"{scheme}://{host}{'' if not port or port == default else ':' + str(port)}{path}"


async def run_check(device: Device) -> CheckResult:
    method = device.monitor_method
    timeout_s = max(0.2, device.monitor_timeout_ms / 1000)
    attempts = max(1, device.monitor_retries + 1)
    last: CheckResult | None = None
    try:
        for _ in range(attempts):
            if method == "icmp":
                r = await diagnostics.ping(device.ip, count=device.monitor_packets, timeout_s=timeout_s, interval_s=0.2)
                if r.get("error") and not r["received"] and ("not installed" in r["error"] or "permitted" in r["error"].lower()):
                    return CheckResult("error", error=r["error"][:255])
                last = CheckResult(
                    "up" if r["received"] else "down",
                    latency_ms=r["avg_ms"], min_ms=r["min_ms"], max_ms=r["max_ms"], loss_pct=r["loss_pct"],
                    error=None if r["received"] else ("; ".join(r["errors"])[:255] or "no ICMP reply"),
                )
            elif method == "tcp":
                port = device.monitor_port or 80
                r = await diagnostics.tcp_check(device.ip, device.ip, port, timeout_s)
                last = CheckResult(
                    "up" if r["open"] else "down", latency_ms=r["response_ms"] if r["open"] else None,
                    min_ms=r["response_ms"] if r["open"] else None, max_ms=r["response_ms"] if r["open"] else None,
                    loss_pct=0.0 if r["open"] else 100.0, error=r["error"],
                )
            elif method in ("http", "https"):
                r = await diagnostics.http_check(_url(device), timeout_s, device.monitor_verify_tls, device.monitor_expect_status)
                last = CheckResult(
                    "up" if r["ok"] else "down", latency_ms=r["latency_ms"], min_ms=r["latency_ms"], max_ms=r["latency_ms"],
                    loss_pct=0.0 if r["ok"] else 100.0, error=r["error"],
                )
            else:
                return CheckResult("error", error=f"unknown method {method}")
            if last.result == "up":
                return last
    except Exception as e:  # noqa: BLE001 - a crash in the checker is a monitoring failure, not a device failure
        log.exception("check failed for device %s", device.id)
        return CheckResult("error", error=f"monitoring error: {e}"[:255])
    return last or CheckResult("error", error="no result")


async def _first_failure_ts(db: AsyncSession, device: Device, now: datetime) -> datetime:
    q = select(func.min(HeartbeatSample.ts)).where(
        HeartbeatSample.device_id == device.id,
        HeartbeatSample.result == "down",
        HeartbeatSample.ts > (device.last_success or datetime(1970, 1, 1, tzinfo=timezone.utc)),
    )
    return (await db.execute(q)).scalar() or now


async def _set_status(db: AsyncSession, device: Device, new: str, now: datetime) -> str:
    old = device.status
    if old != new:
        device.status = new
        device.status_changed_at = now
        db.add(DeviceHistory(device_id=device.id, field="status", old_value=old, new_value=new, actor="monitor"))
    return old


async def apply_result(db: AsyncSession, device: Device, res: CheckResult, now: datetime | None = None) -> None:
    now = now or datetime.now(timezone.utc)
    db.add(
        HeartbeatSample(
            device_id=device.id, ts=now, result=res.result, method=device.monitor_method,
            latency_ms=res.latency_ms, min_ms=res.min_ms, max_ms=res.max_ms, loss_pct=res.loss_pct, error=res.error,
        )
    )
    device.last_check = now
    if device.monitoring_since is None:
        device.monitoring_since = now
    if res.result == "error":
        # Monitoring failure: keep the device state untouched.
        device.last_error = res.error
        return

    name = f"{device.name} ({device.ip})"
    if res.result == "up":
        device.consecutive_successes += 1
        device.consecutive_failures = 0
        device.last_success = now
        device.last_seen = now
        device.last_latency_ms = res.latency_ms
        device.last_loss_pct = res.loss_pct
        device.last_error = None

        degraded_reasons = []
        if device.latency_threshold_ms and res.latency_ms is not None and res.latency_ms > device.latency_threshold_ms:
            degraded_reasons.append(f"latency {res.latency_ms:.1f} ms > {device.latency_threshold_ms:g} ms")
        if device.loss_threshold_pct is not None and res.loss_pct is not None and res.loss_pct > device.loss_threshold_pct:
            degraded_reasons.append(f"packet loss {res.loss_pct:.0f}% > {device.loss_threshold_pct:g}%")

        if device.status == "offline":
            if device.consecutive_successes >= device.recovery_threshold:
                await _recover(db, device, now, name)
                await _set_status(db, device, "warning" if degraded_reasons else "online", now)
        elif device.status in ("unknown", "disabled"):
            await _set_status(db, device, "warning" if degraded_reasons else "online", now)
        else:
            await _set_status(db, device, "warning" if degraded_reasons else "online", now)

        # Threshold alerts
        if device.status != "offline":
            await _threshold_alerts(db, device, res, name)
    else:
        device.consecutive_failures += 1
        device.consecutive_successes = 0
        device.last_failure = now
        device.last_error = res.error
        device.last_loss_pct = res.loss_pct
        if device.status == "unknown" and device.consecutive_failures >= device.failure_threshold:
            # Never answered since monitoring started: no prior uptime, so this is not an outage.
            await _set_status(db, device, "offline", now)
            await emit_event(db, "device_unreachable", f"{name} has not responded since monitoring started: {res.error or 'no response'}",
                             "warning", device_id=device.id, subnet_id=device.subnet_id)
        elif device.status != "offline" and device.consecutive_failures >= device.failure_threshold:
            started = await _first_failure_ts(db, device, now)
            await _set_status(db, device, "offline", now)
            db.add(Outage(device_id=device.id, started_at=started, confirmed_at=now, cause=res.error))
            await emit_event(
                db, "device_offline", f"{name} is offline: {res.error or 'no response'}", "critical",
                device_id=device.id, subnet_id=device.subnet_id,
                details={"method": device.monitor_method, "failures": device.consecutive_failures},
            )
            await raise_alert(db, "device_offline", f"device_offline:{device.id}", f"{device.name} is offline",
                              f"{name} stopped responding to {device.monitor_method.upper()} checks "
                              f"({device.consecutive_failures} consecutive failures). Last error: {res.error}",
                              device_id=device.id)
            if device.is_gateway:
                await emit_event(db, "gateway_offline", f"Gateway {name} is unavailable", "critical", device_id=device.id)
                await raise_alert(db, "gateway_unavailable", f"gateway:{device.id}", f"Gateway {device.name} unavailable",
                                  f"The network gateway {name} is not responding.", device_id=device.id)
            if device.device_type in ("router", "gateway", "firewall") and not device.is_gateway:
                await emit_event(db, "router_offline", f"Router {name} is unavailable", "critical", device_id=device.id)
                await raise_alert(db, "router_unavailable", f"router:{device.id}", f"Router {device.name} unavailable",
                                  f"Router {name} is not responding.", device_id=device.id)
            if device.device_type in ("switch", "managed_switch"):
                await emit_event(db, "switch_offline", f"Switch {name} is unavailable", "critical", device_id=device.id)
                await raise_alert(db, "switch_unavailable", f"switch:{device.id}", f"Switch {device.name} unavailable",
                                  f"Switch {name} is not responding.", device_id=device.id)
            await resolve_alert(db, f"latency:{device.id}")
            await resolve_alert(db, f"loss:{device.id}")


async def _recover(db: AsyncSession, device: Device, now: datetime, name: str) -> None:
    outage = (
        await db.execute(
            select(Outage).where(Outage.device_id == device.id, Outage.ended_at.is_(None)).order_by(Outage.started_at.desc()).limit(1)
        )
    ).scalar_one_or_none()
    duration = None
    if outage:
        # The outage ends at the first successful check of the recovery streak, not when the
        # recovery threshold was reached, so downtime is not inflated by the confirmation checks.
        last_down = (await db.execute(select(func.max(HeartbeatSample.ts)).where(
            HeartbeatSample.device_id == device.id, HeartbeatSample.result == "down"))).scalar()
        first_up = None
        if last_down:
            first_up = (await db.execute(select(func.min(HeartbeatSample.ts)).where(
                HeartbeatSample.device_id == device.id, HeartbeatSample.result == "up", HeartbeatSample.ts > last_down))).scalar()
        outage.ended_at = first_up if first_up and first_up > outage.started_at else now
        duration = (outage.ended_at - outage.started_at).total_seconds()
    msg = f"{name} recovered" + (f" after {_fmt_duration(duration)} of downtime" if duration else "")
    await emit_event(db, "device_recovered", msg, "info", device_id=device.id, subnet_id=device.subnet_id,
                     details={"downtime_s": duration})
    await resolve_alert(db, f"device_offline:{device.id}")
    await resolve_alert(db, f"gateway:{device.id}")
    await resolve_alert(db, f"switch:{device.id}")
    await resolve_alert(db, f"router:{device.id}")
    await raise_alert(db, "device_online", f"device_online:{device.id}", f"{device.name} is back online", msg,
                      device_id=device.id, auto_resolve=True)
    if device.is_gateway:
        await emit_event(db, "gateway_online", f"Gateway {name} is reachable again", "info", device_id=device.id)


async def _threshold_alerts(db: AsyncSession, device: Device, res: CheckResult, name: str) -> None:
    if device.latency_threshold_ms and res.latency_ms is not None:
        key = f"latency:{device.id}"
        if res.latency_ms > device.latency_threshold_ms:
            a = await raise_alert(db, "high_latency", key, f"High latency on {device.name}",
                                  f"{name} latency {res.latency_ms:.1f} ms exceeds {device.latency_threshold_ms:g} ms",
                                  device_id=device.id, details={"latency_ms": res.latency_ms})
            if a is not None and a.occurrences == 1:
                await emit_event(db, "latency_threshold", f"{name} latency {res.latency_ms:.1f} ms exceeds threshold",
                                 "warning", device_id=device.id)
        else:
            await resolve_alert(db, key)
    if device.loss_threshold_pct is not None and res.loss_pct is not None:
        key = f"loss:{device.id}"
        if res.loss_pct > device.loss_threshold_pct:
            a = await raise_alert(db, "packet_loss", key, f"Packet loss on {device.name}",
                                  f"{name} packet loss {res.loss_pct:.0f}% exceeds {device.loss_threshold_pct:g}%",
                                  device_id=device.id, details={"loss_pct": res.loss_pct})
            if a is not None and a.occurrences == 1:
                await emit_event(db, "packet_loss", f"{name} packet loss {res.loss_pct:.0f}%", "warning", device_id=device.id)
        else:
            await resolve_alert(db, key)


def _fmt_duration(s: float | None) -> str:
    if s is None:
        return "-"
    s = int(s)
    d, s = divmod(s, 86400)
    h, s = divmod(s, 3600)
    m, s = divmod(s, 60)
    if d:
        return f"{d}d {h}h {m}m"
    if h:
        return f"{h}h {m}m"
    if m:
        return f"{m}m {s}s"
    return f"{s}s"


# --------------------------------------------------------------------------- history & availability
async def find_gaps(db: AsyncSession, device: Device, start: datetime, end: datetime, gap_factor: float) -> list[dict]:
    """Periods where no sample was recorded although one was expected (monitoring gaps)."""
    threshold = device.monitor_interval_s * gap_factor
    rows = (
        await db.execute(
            text(
                """
                SELECT prev_ts, ts FROM (
                  SELECT ts, lag(ts) OVER (ORDER BY ts) AS prev_ts
                  FROM heartbeat_samples WHERE device_id = :d AND ts BETWEEN :s AND :e
                ) x WHERE prev_ts IS NOT NULL AND extract(epoch FROM ts - prev_ts) > :t
                ORDER BY ts
                """
            ),
            {"d": device.id, "s": start, "e": end, "t": threshold},
        )
    ).all()
    gaps = [{"start": r[0], "end": r[1], "duration_s": (r[1] - r[0]).total_seconds()} for r in rows]
    # trailing gap: monitoring enabled but no recent sample
    if device.monitor_enabled and device.last_check and end >= datetime.now(timezone.utc) - timedelta(seconds=5):
        since = (datetime.now(timezone.utc) - device.last_check).total_seconds()
        if since > threshold:
            gaps.append({"start": device.last_check, "end": datetime.now(timezone.utc), "duration_s": since, "ongoing": True})
    return gaps


async def availability(db: AsyncSession, device: Device, start: datetime, end: datetime, gap_factor: float = 2.5) -> dict:
    """Availability from valid samples only; 'error' samples and gaps are reported separately."""
    from ..models import HeartbeatHourly

    raw_counts = (
        await db.execute(
            select(HeartbeatSample.result, func.count())
            .where(HeartbeatSample.device_id == device.id, HeartbeatSample.ts.between(start, end))
            .group_by(HeartbeatSample.result)
        )
    ).all()
    counts = {r: c for r, c in raw_counts}
    raw_min = (
        await db.execute(select(func.min(HeartbeatSample.ts)).where(HeartbeatSample.device_id == device.id))
    ).scalar()
    # Add hourly rollups for the part of the window that predates retained raw samples.
    if raw_min and start < raw_min:
        hourly = (
            await db.execute(
                select(func.sum(HeartbeatHourly.up), func.sum(HeartbeatHourly.down), func.sum(HeartbeatHourly.errors))
                .where(HeartbeatHourly.device_id == device.id, HeartbeatHourly.hour >= start,
                       HeartbeatHourly.hour < raw_min - timedelta(hours=1))
            )
        ).one()
        counts["up"] = counts.get("up", 0) + (hourly[0] or 0)
        counts["down"] = counts.get("down", 0) + (hourly[1] or 0)
        counts["error"] = counts.get("error", 0) + (hourly[2] or 0)
    up, down, err = counts.get("up", 0), counts.get("down", 0), counts.get("error", 0)
    valid = up + down
    lat = (
        await db.execute(
            select(func.min(HeartbeatSample.min_ms), func.avg(HeartbeatSample.latency_ms), func.max(HeartbeatSample.max_ms),
                   func.avg(HeartbeatSample.loss_pct))
            .where(HeartbeatSample.device_id == device.id, HeartbeatSample.ts.between(start, end), HeartbeatSample.result != "error")
        )
    ).one()
    outages = (
        await db.execute(
            select(Outage).where(
                Outage.device_id == device.id,
                Outage.started_at < end,
                (Outage.ended_at.is_(None)) | (Outage.ended_at > start),
            ).order_by(Outage.started_at.desc())
        )
    ).scalars().all()
    now = datetime.now(timezone.utc)
    downtime = 0.0
    for o in outages:
        s = max(o.started_at, start)
        e = min(o.ended_at or now, end)
        downtime += max(0.0, (e - s).total_seconds())
    gaps = await find_gaps(db, device, start, end, gap_factor)
    last_outage = (
        await db.execute(select(Outage).where(Outage.device_id == device.id).order_by(Outage.started_at.desc()).limit(1))
    ).scalar_one_or_none()
    return {
        "samples": {"up": up, "down": down, "error": err, "valid": valid},
        "availability_pct": round(100.0 * up / valid, 3) if valid else None,
        "min_ms": lat[0], "avg_ms": round(lat[1], 3) if lat[1] is not None else None, "max_ms": lat[2],
        "avg_loss_pct": round(lat[3], 2) if lat[3] is not None else None,
        "downtime_s": round(downtime, 1),
        "outage_count": len(outages),
        "gap_count": len(gaps),
        "gap_s": round(sum(g["duration_s"] for g in gaps), 1),
        "last_downtime": None if not last_outage else {
            "started_at": last_outage.started_at, "ended_at": last_outage.ended_at,
            "duration_s": ((last_outage.ended_at or now) - last_outage.started_at).total_seconds(),
        },
    }


async def total_downtime(db: AsyncSession, device_id: int) -> float:
    now = datetime.now(timezone.utc)
    rows = (await db.execute(select(Outage.started_at, Outage.ended_at).where(Outage.device_id == device_id))).all()
    return sum(((e or now) - s).total_seconds() for s, e in rows)


def bucket_seconds(start: datetime, end: datetime, points: int = 600) -> int:
    span = (end - start).total_seconds()
    for b in (10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400):
        if span / b <= points:
            return b
    return 86400


async def series(db: AsyncSession, device: Device, start: datetime, end: datetime) -> dict:
    """Bucketed heartbeat series. Raw samples are returned when the window is small."""
    from ..models import HeartbeatHourly

    span = (end - start).total_seconds()
    expected = span / max(device.monitor_interval_s, 1)
    if expected <= 1500:
        rows = (
            await db.execute(
                select(HeartbeatSample.ts, HeartbeatSample.result, HeartbeatSample.latency_ms, HeartbeatSample.loss_pct,
                       HeartbeatSample.min_ms, HeartbeatSample.max_ms, HeartbeatSample.error)
                .where(HeartbeatSample.device_id == device.id, HeartbeatSample.ts.between(start, end))
                .order_by(HeartbeatSample.ts)
            )
        ).all()
        return {
            "resolution": "raw",
            "bucket_s": device.monitor_interval_s,
            "points": [
                {"ts": r[0], "result": r[1], "latency_ms": r[2], "loss_pct": r[3], "min_ms": r[4], "max_ms": r[5], "error": r[6]}
                for r in rows
            ],
        }
    bucket = bucket_seconds(start, end)
    raw_min = (
        await db.execute(select(func.min(HeartbeatSample.ts)).where(HeartbeatSample.device_id == device.id))
    ).scalar()
    points = []
    if bucket >= 3600 and raw_min and start < raw_min:
        hrows = (
            await db.execute(
                select(HeartbeatHourly).where(HeartbeatHourly.device_id == device.id,
                                              HeartbeatHourly.hour.between(start, raw_min)).order_by(HeartbeatHourly.hour)
            )
        ).scalars().all()
        for h in hrows:
            points.append({"ts": h.hour, "up": h.up, "down": h.down, "error": h.errors, "latency_ms": h.avg_ms,
                           "min_ms": h.min_ms, "max_ms": h.max_ms, "loss_pct": h.avg_loss})
    rows = (
        await db.execute(
            text(
                """
                SELECT date_bin(make_interval(secs => :b), ts, TIMESTAMPTZ '2000-01-01') AS bucket,
                  count(*) FILTER (WHERE result='up'), count(*) FILTER (WHERE result='down'),
                  count(*) FILTER (WHERE result='error'),
                  avg(latency_ms), min(min_ms), max(max_ms), avg(loss_pct)
                FROM heartbeat_samples WHERE device_id=:d AND ts BETWEEN :s AND :e
                GROUP BY 1 ORDER BY 1
                """
            ),
            {"b": bucket, "d": device.id, "s": start, "e": end},
        )
    ).all()
    for r in rows:
        points.append({"ts": r[0], "up": r[1], "down": r[2], "error": r[3], "latency_ms": r[4], "min_ms": r[5],
                       "max_ms": r[6], "loss_pct": r[7]})
    points.sort(key=lambda p: p["ts"])
    return {"resolution": "bucketed", "bucket_s": bucket, "points": points}


async def schedule_due(db: AsyncSession, limit: int) -> list[Device]:
    now = datetime.now(timezone.utc)
    q = (
        select(Device)
        .where(Device.monitor_enabled.is_(True), Device.ip.is_not(None), Device.inventory_only.is_(False),
               (Device.next_check.is_(None)) | (Device.next_check <= now))
        .order_by(Device.next_check.nulls_first())
        .limit(limit)
        .with_for_update(skip_locked=True)
    )
    devices = (await db.execute(q)).scalars().all()
    for d in devices:
        d.next_check = now + timedelta(seconds=d.monitor_interval_s)
    await db.commit()
    return list(devices)


async def mark_disabled(db: AsyncSession) -> None:
    """Status of devices that heartbeat does not own: inventory-only, discovery-tracked, or monitoring switched off."""
    await db.execute(
        Device.__table__.update()
        .where(and_(Device.inventory_only.is_(True), Device.status != "inventory_only"))
        .values(status="inventory_only")
    )
    await db.execute(
        Device.__table__.update()
        .where(and_(Device.monitor_enabled.is_(False), Device.inventory_only.is_(False), Device.discovery_tracked.is_(False),
                    Device.status != "disabled"))
        .values(status="disabled")
    )
