from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import String, cast, func, select, text
from sqlalchemy.dialects.postgresql import INET
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import get_session
from ..models import (
    Alert,
    Device,
    DeviceFingerprint,
    DNSCheck,
    DNSServer,
    Event,
    HeartbeatSample,
    Interface,
    IPAddress,
    IPConflict,
    NeighborEntry,
    Outage,
    PortChange,
    PortScan,
    ServiceRecord,
    Subnet,
    SystemMetric,
    User,
)
from ..security import require_viewer
from ..services.heartbeat import bucket_seconds
from ..services.settings_store import get_section
from .common import TimeRange, csv_response, json_response, to_dict
from .devices import heartbeat_overview
from .ipam import subnet_stats

router = APIRouter(prefix="/api/analytics", tags=["analytics"])
reports_router = APIRouter(prefix="/api/reports", tags=["reports"])


@router.get("/overview")
async def overview(tr: TimeRange = Depends(), user: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    b = bucket_seconds(tr.start, tr.end, 300)
    p = {"b": b, "s": tr.start, "e": tr.end}
    lat = (await db.execute(text(
        """SELECT date_bin(make_interval(secs => :b), ts, TIMESTAMPTZ '2000-01-01'), avg(latency_ms), max(max_ms), avg(loss_pct),
                  count(*) FILTER (WHERE result='up'), count(*) FILTER (WHERE result='down'), count(*) FILTER (WHERE result='error')
           FROM heartbeat_samples WHERE ts BETWEEN :s AND :e GROUP BY 1 ORDER BY 1"""), p)).all()
    outages = (await db.execute(text(
        """SELECT date_bin(make_interval(secs => :b), started_at, TIMESTAMPTZ '2000-01-01'), count(*)
           FROM outages WHERE started_at BETWEEN :s AND :e GROUP BY 1 ORDER BY 1"""), p)).all()
    traffic = (await db.execute(text(
        """SELECT date_bin(make_interval(secs => :b), t.ts, TIMESTAMPTZ '2000-01-01'), sum(t.rx_bytes), sum(t.tx_bytes)
           FROM traffic_samples t JOIN interfaces i ON i.id = t.interface_id
           WHERE t.ts BETWEEN :s AND :e AND i.monitored AND i.if_type IS DISTINCT FROM 'loopback' GROUP BY 1 ORDER BY 1"""), p)).all()
    top_if = (await db.execute(text(
        """SELECT i.id, i.name, i.source, d.name, sum(t.rx_bytes) rx, sum(t.tx_bytes) tx,
                  max(greatest(coalesce(t.util_in_pct,0), coalesce(t.util_out_pct,0))) util, sum(t.rx_errors+t.tx_errors), sum(t.rx_drops+t.tx_drops)
           FROM traffic_samples t JOIN interfaces i ON i.id=t.interface_id LEFT JOIN devices d ON d.id=i.device_id
           WHERE t.ts BETWEEN :s AND :e GROUP BY 1,2,3,4 ORDER BY (sum(t.rx_bytes)+sum(t.tx_bytes)) DESC LIMIT 10"""), p)).all()
    sysm = (await db.execute(text(
        """SELECT date_bin(make_interval(secs => :b), ts, TIMESTAMPTZ '2000-01-01'), avg(cpu_pct), avg(mem_pct), avg(disk_pct), max(cpu_pct)
           FROM system_metrics WHERE ts BETWEEN :s AND :e GROUP BY 1 ORDER BY 1"""), p)).all()
    spikes = (await db.execute(select(Event).where(Event.type == "bandwidth_spike", Event.ts.between(tr.start, tr.end)).order_by(Event.ts.desc()).limit(50))).scalars()
    hb = await heartbeat_overview(tr, user, db)
    devs = [d for d in hb["devices"] if d["availability_pct"] is not None]
    mon = await get_section(db, "monitoring")
    gw = None
    gw_id = mon.get("gateway_device_id") or (await db.execute(select(Device.id).where(Device.is_gateway.is_(True)).limit(1))).scalar()
    if gw_id:
        gw = next((d for d in hb["devices"] if d["id"] == gw_id), None)
    mon_fail = (await db.execute(text(
        "SELECT job, failures, runs, last_error, last_error_at FROM worker_status ORDER BY failures DESC"))).all()
    return {
        "start": tr.start, "end": tr.end, "bucket_s": b,
        "latency": [{"ts": r[0], "avg_ms": r[1], "max_ms": r[2], "loss_pct": r[3], "up": r[4], "down": r[5], "errors": r[6]} for r in lat],
        "outages": [{"ts": r[0], "count": r[1]} for r in outages],
        "traffic": [{"ts": r[0], "rx_bytes": int(r[1] or 0), "tx_bytes": int(r[2] or 0), "rx_bps": (r[1] or 0) * 8 / b, "tx_bps": (r[2] or 0) * 8 / b} for r in traffic],
        "top_interfaces": [{"id": r[0], "name": r[1], "source": r[2], "device": r[3] or "Monitoring host", "rx_bytes": int(r[4] or 0),
                            "tx_bytes": int(r[5] or 0), "util_peak": r[6], "errors": int(r[7] or 0), "drops": int(r[8] or 0)} for r in top_if],
        "system": [{"ts": r[0], "cpu_pct": r[1], "mem_pct": r[2], "disk_pct": r[3], "cpu_max": r[4]} for r in sysm],
        "availability": sorted(devs, key=lambda d: d["availability_pct"])[:50],
        "gateway": gw,
        "spikes": [to_dict(e) for e in spikes],
        "monitoring_failures": {
            "error_samples": sum(r[6] for r in lat),
            "jobs": [{"job": r[0], "failures": r[1], "runs": r[2], "last_error": r[3], "last_error_at": r[4]} for r in mon_fail],
        },
        "totals": {
            "outages": sum(r[1] for r in outages),
            "samples": sum(r[4] + r[5] for r in lat),
            "avg_availability": round(sum(d["availability_pct"] for d in devs) / len(devs), 3) if devs else None,
        },
    }


@router.get("/compare-devices")
async def compare_devices(ids: str = Query(..., max_length=200), tr: TimeRange = Depends(), _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    try:
        id_list = [int(x) for x in ids.split(",") if x][:10]
    except ValueError:
        raise HTTPException(400, "ids must be integers")
    b = bucket_seconds(tr.start, tr.end, 400)
    rows = (await db.execute(text(
        """SELECT device_id, date_bin(make_interval(secs => :b), ts, TIMESTAMPTZ '2000-01-01'), avg(latency_ms), avg(loss_pct),
                  count(*) FILTER (WHERE result='up'), count(*) FILTER (WHERE result='down')
           FROM heartbeat_samples WHERE device_id = ANY(:ids) AND ts BETWEEN :s AND :e GROUP BY 1,2 ORDER BY 2"""),
        {"b": b, "ids": id_list, "s": tr.start, "e": tr.end})).all()
    names = {d.id: d.name for d in (await db.execute(select(Device).where(Device.id.in_(id_list)))).scalars()}
    series = {i: [] for i in id_list if i in names}
    for r in rows:
        series[r[0]].append({"ts": r[1], "avg_ms": r[2], "loss_pct": r[3], "up": r[4], "down": r[5]})
    return {"bucket_s": b, "series": [{"device_id": i, "name": names[i], "points": pts} for i, pts in series.items()]}


@router.get("/network")
async def network_analytics(tr: TimeRange = Depends(), user: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    """Network overview, security, IPAM and performance analytics in one call."""
    async def group(col, model, *where):
        q = select(col, func.count()).select_from(model)
        for w in where:
            q = q.where(w)
        return [{"key": k or "unknown", "count": n} for k, n in (await db.execute(q.group_by(col).order_by(func.count().desc()))).all()]

    by_type = await group(Device.device_type, Device)
    by_status = await group(Device.status, Device)
    by_os = await group(Device.os_family, Device)
    by_vendor = (await group(Device.vendor, Device))[:15]
    ip_by_type = await group(IPAddress.device_type, IPAddress, IPAddress.status == "online")
    conf = (await db.execute(text("""SELECT CASE WHEN type_confidence >= 85 THEN 'high (>=85%)' WHEN type_confidence >= 60 THEN 'medium (60-84%)'
                                     ELSE 'unclassified (<60%)' END, count(*) FROM fingerprints GROUP BY 1"""))).all()
    b = bucket_seconds(tr.start, tr.end, 120)
    p = {"b": b, "s": tr.start, "e": tr.end}
    sec = (await db.execute(text("""SELECT date_bin(make_interval(secs => :b), ts, TIMESTAMPTZ '2000-01-01'), type, count(*) FROM events
                                    WHERE ts BETWEEN :s AND :e AND type = ANY(:types) GROUP BY 1, 2 ORDER BY 1"""),
                            {**p, "types": ["device_discovered", "device_disappeared", "mac_changed", "neighbor_mac_changed", "ip_conflict",
                                            "port_opened", "port_closed", "service_changed", "neighbor_new"]})).all()
    subnets = [await subnet_stats(db, s) for s in (await db.execute(select(Subnet).order_by(cast(Subnet.cidr, INET)))).scalars()]
    services = (await db.execute(text("""SELECT coalesce(service, 'unknown'), count(*) FROM services WHERE state = 'open'
                                         GROUP BY 1 ORDER BY 2 DESC LIMIT 15"""))).all()
    dns = (await db.execute(text("""SELECT s.address, avg(c.response_ms), count(*) FILTER (WHERE c.ok) * 100.0 / nullif(count(*), 0)
                                    FROM dns_checks c JOIN dns_servers s ON s.id = c.server_id WHERE c.ts BETWEEN :s AND :e GROUP BY 1"""), p)).all()
    perf = (await db.execute(text("""SELECT d.name, avg(h.latency_ms), avg(h.loss_pct), max(h.max_ms) FROM heartbeat_samples h
                                     JOIN devices d ON d.id = h.device_id WHERE h.ts BETWEEN :s AND :e AND h.result = 'up'
                                     GROUP BY d.name ORDER BY 2 DESC NULLS LAST LIMIT 15"""), p)).all()
    return {
        "inventory": {"by_type": by_type, "by_status": by_status, "by_os": by_os, "by_vendor": by_vendor, "addresses_by_type": ip_by_type,
                      "classification_confidence": [{"key": k, "count": n} for k, n in conf]},
        "security": {"bucket_s": b, "events": [{"ts": t, "type": ty, "count": n} for t, ty, n in sec],
                     "open_services": [{"key": k, "count": n} for k, n in services],
                     "open_alerts": (await db.execute(select(func.count()).select_from(Alert).where(Alert.status != "resolved"))).scalar()},
        "ipam": [{k: s[k] for k in ("name", "cidr", "usable_capacity", "used", "online", "offline", "reserved", "available", "available_reliable",
                                     "utilization_pct", "static", "dhcp", "dhcp_range_size")} for s in subnets],
        "performance": {"latency": [{"device": n, "avg_ms": a, "avg_loss_pct": l, "max_ms": m} for n, a, l, m in perf],
                        "dns": [{"server": s_, "avg_ms": a, "availability_pct": av} for s_, a, av in dns]},
    }


# ---------------------------------------------------------------- reports
REPORTS = {
    "devices": "Device inventory", "ip-inventory": "IP inventory", "subnets": "Subnet utilization", "conflicts": "IP conflicts",
    "availability": "Device availability", "uptime": "Device uptime", "gateway": "Gateway performance",
    "switches": "Switch performance", "interfaces": "Interface performance", "traffic": "Traffic", "bandwidth": "Bandwidth utilization",
    "system": "System resource utilization", "outages": "Outages", "events": "Network events", "alerts": "Alerts",
    "services": "Open ports & services", "port-changes": "Port changes", "port-scans": "Port scan history",
    "fingerprints": "Device fingerprints", "security-events": "Security events", "neighbors": "ARP / neighbor history",
    "dns-checks": "DNS server checks", "flows": "Top flow talkers",
}


@reports_router.get("")
async def list_reports(_: User = Depends(require_viewer)):
    return [{"id": k, "name": v} for k, v in REPORTS.items()]


async def build_report(kind: str, tr: TimeRange, user: User, db: AsyncSession) -> list[dict]:
    if kind == "devices":
        subnets = {s.id: s.cidr for s in (await db.execute(select(Subnet))).scalars()}
        return [{**to_dict(d, {"snmp_info", "snmp_credential_id", "next_check"}), "subnet": subnets.get(d.subnet_id)}
                for d in (await db.execute(select(Device).order_by(cast(Device.ip, INET)))).scalars()]
    if kind == "ip-inventory":
        subnets = {s.id: s.cidr for s in (await db.execute(select(Subnet))).scalars()}
        return [{**to_dict(r), "subnet": subnets.get(r.subnet_id)} for r in (await db.execute(select(IPAddress).order_by(cast(IPAddress.ip, INET)))).scalars()]
    if kind == "subnets":
        out = []
        for s in (await db.execute(select(Subnet).order_by(cast(Subnet.cidr, INET)))).scalars():
            st = await subnet_stats(db, s)
            out.append({k: st[k] for k in ("name", "cidr", "vlan", "gateway", "network_address", "subnet_mask", "broadcast_address",
                                          "total_capacity", "usable_capacity", "detected_devices", "online", "offline", "used",
                                          "reserved", "available", "available_reliable", "utilization_pct", "last_scan_at", "status")})
        return out
    if kind == "conflicts":
        return [to_dict(c) for c in (await db.execute(select(IPConflict).order_by(IPConflict.detected_at.desc()))).scalars()]
    if kind in ("availability", "uptime", "gateway", "switches"):
        hb = await heartbeat_overview(tr, user, db)
        rows = hb["devices"]
        if kind == "gateway":
            gws = set((await db.execute(select(Device.id).where(Device.is_gateway.is_(True)))).scalars())
            rows = [d for d in rows if d["id"] in gws]
        if kind == "switches":
            rows = [d for d in rows if d["device_type"] == "switch"]
        span = (tr.end - tr.start).total_seconds()
        return [{
            "device": d["name"], "ip": d["ip"], "type": d["device_type"], "status": d["status"], "method": d["method"],
            "availability_pct": d["availability_pct"], "uptime_s": round(span - d["downtime_s"], 0) if d["availability_pct"] is not None else None,
            "downtime_s": d["downtime_s"], "total_downtime_s": d["total_downtime_s"], "samples_up": d["samples_up"],
            "samples_down": d["samples_down"], "monitoring_errors": d["samples_error"], "min_ms": d["min_ms"], "avg_ms": d["avg_ms"],
            "max_ms": d["max_ms"], "avg_loss_pct": d["avg_loss_pct"], "last_success": d["last_success"], "last_failure": d["last_failure"],
            "period_start": tr.start, "period_end": tr.end,
        } for d in rows]
    if kind in ("interfaces", "traffic", "bandwidth"):
        rows = (await db.execute(text(
            """SELECT i.id, coalesce(d.name, 'Monitoring host'), coalesce(d.ip, ''), i.name, i.description, i.if_index, i.source,
                      i.oper_status, coalesce(i.speed_override_bps, i.speed_bps), avg(t.rx_bps), avg(t.tx_bps), max(t.rx_bps), max(t.tx_bps),
                      sum(t.rx_bytes), sum(t.tx_bytes), max(greatest(coalesce(t.util_in_pct,0), coalesce(t.util_out_pct,0))),
                      avg(greatest(coalesce(t.util_in_pct,0), coalesce(t.util_out_pct,0))),
                      sum(t.rx_errors), sum(t.tx_errors), sum(t.rx_drops), sum(t.tx_drops), count(t.id)
               FROM interfaces i LEFT JOIN devices d ON d.id = i.device_id
               LEFT JOIN traffic_samples t ON t.interface_id = i.id AND t.ts BETWEEN :s AND :e
               GROUP BY i.id, d.name, d.ip ORDER BY 2, i.if_index, i.name"""), {"s": tr.start, "e": tr.end})).all()
        return [{
            "device": r[1], "device_ip": r[2], "interface": r[3], "description": r[4], "if_index": r[5],
            "data_source": "SNMP" if r[6] == "snmp" else "host /proc/net/dev", "status": r[7], "speed_bps": r[8],
            "avg_rx_bps": r[9], "avg_tx_bps": r[10], "peak_rx_bps": r[11], "peak_tx_bps": r[12], "rx_bytes": r[13], "tx_bytes": r[14],
            "peak_util_pct": r[15] if r[8] else None, "avg_util_pct": r[16] if r[8] else None, "rx_errors": r[17], "tx_errors": r[18],
            "rx_drops": r[19], "tx_drops": r[20], "samples": r[21], "period_start": tr.start, "period_end": tr.end,
        } for r in rows]
    if kind == "system":
        b = bucket_seconds(tr.start, tr.end, 1000)
        rows = (await db.execute(text(
            """SELECT date_bin(make_interval(secs => :b), ts, TIMESTAMPTZ '2000-01-01'), avg(cpu_pct), max(cpu_pct), avg(load1), avg(mem_pct),
                      max(mem_pct), avg(swap_pct), avg(disk_pct), avg(disk_read_bps), avg(disk_write_bps), avg(net_rx_bps), avg(net_tx_bps)
               FROM system_metrics WHERE ts BETWEEN :s AND :e GROUP BY 1 ORDER BY 1"""), {"b": b, "s": tr.start, "e": tr.end})).all()
        return [{"ts": r[0], "cpu_avg_pct": r[1], "cpu_max_pct": r[2], "load1": r[3], "mem_avg_pct": r[4], "mem_max_pct": r[5],
                 "swap_avg_pct": r[6], "disk_avg_pct": r[7], "disk_read_bps": r[8], "disk_write_bps": r[9], "net_rx_bps": r[10],
                 "net_tx_bps": r[11]} for r in rows]
    if kind == "outages":
        now = datetime.now(timezone.utc)
        rows = (await db.execute(select(Outage, Device.name, Device.ip).join(Device, Device.id == Outage.device_id)
                                 .where(Outage.started_at < tr.end, (Outage.ended_at.is_(None)) | (Outage.ended_at > tr.start))
                                 .order_by(Outage.started_at.desc()))).all()
        return [{"device": n, "ip": ip, "started_at": o.started_at, "confirmed_at": o.confirmed_at, "ended_at": o.ended_at,
                 "duration_s": ((o.ended_at or now) - o.started_at).total_seconds(), "ongoing": o.ended_at is None, "cause": o.cause}
                for o, n, ip in rows]
    if kind == "events":
        rows = (await db.execute(select(Event).where(Event.ts.between(tr.start, tr.end)).order_by(Event.ts.desc()).limit(100000))).scalars()
        return [to_dict(e) for e in rows]
    if kind == "alerts":
        rows = (await db.execute(select(Alert).where(Alert.last_triggered >= tr.start, Alert.first_triggered <= tr.end).order_by(Alert.first_triggered.desc()))).scalars()
        return [to_dict(a, {"dedup_key"}) for a in rows]
    if kind == "services":
        return [{**to_dict(r, {"tls"}), "tls_not_after": (r.tls or {}).get("not_after"), "tls_days_left": (r.tls or {}).get("days_left"),
                 "http_title": (r.tls or {}).get("http_title")}
                for r in (await db.execute(select(ServiceRecord).order_by(cast(ServiceRecord.ip, INET), ServiceRecord.port))).scalars()]
    if kind == "port-changes":
        return [to_dict(c) for c in (await db.execute(select(PortChange).where(PortChange.ts.between(tr.start, tr.end))
                                                       .order_by(PortChange.ts.desc()).limit(100000))).scalars()]
    if kind == "port-scans":
        return [to_dict(c, {"summary"}) for c in (await db.execute(select(PortScan).where(PortScan.created_at.between(tr.start, tr.end))
                                                                    .order_by(PortScan.id.desc()))).scalars()]
    if kind == "fingerprints":
        return [{**to_dict(f, {"evidence", "candidates"}), "evidence": "; ".join(f"{e.get('signal')}: {e.get('value')} -> {e.get('suggests')}"
                                                                                 for e in (f.evidence or []))[:2000]}
                for f in (await db.execute(select(DeviceFingerprint).order_by(cast(DeviceFingerprint.ip, INET)))).scalars()]
    if kind == "security-events":
        from .intel import SECURITY_EVENT_TYPES

        return [to_dict(e) for e in (await db.execute(select(Event).where(Event.ts.between(tr.start, tr.end), Event.type.in_(SECURITY_EVENT_TYPES))
                                                       .order_by(Event.ts.desc()).limit(100000))).scalars()]
    if kind == "neighbors":
        return [to_dict(n) for n in (await db.execute(select(NeighborEntry).where(NeighborEntry.last_seen >= tr.start, NeighborEntry.first_seen <= tr.end)
                                                       .order_by(NeighborEntry.ip))).scalars()]
    if kind == "dns-checks":
        rows = (await db.execute(text("""SELECT s.address, s.name, count(c.id), count(c.id) FILTER (WHERE c.ok), avg(c.response_ms), max(c.response_ms),
                                         min(c.ts) FILTER (WHERE NOT c.ok), max(c.ts) FILTER (WHERE NOT c.ok)
                                         FROM dns_servers s LEFT JOIN dns_checks c ON c.server_id = s.id AND c.ts BETWEEN :s AND :e
                                         GROUP BY s.id ORDER BY s.address"""), {"s": tr.start, "e": tr.end})).all()
        return [{"server": r[0], "name": r[1], "checks": r[2], "successful": r[3], "availability_pct": round(100 * r[3] / r[2], 3) if r[2] else None,
                 "avg_ms": r[4], "max_ms": r[5], "first_failure": r[6], "last_failure": r[7], "period_start": tr.start, "period_end": tr.end}
                for r in rows]
    if kind == "flows":
        rows = (await db.execute(text("""SELECT src_ip, dst_ip, protocol, port, sum(bytes), sum(packets), sum(flows) FROM flow_minutes
                                         WHERE ts BETWEEN :s AND :e GROUP BY 1,2,3,4 ORDER BY 5 DESC LIMIT 1000"""), {"s": tr.start, "e": tr.end})).all()
        return [{"src_ip": r[0], "dst_ip": r[1], "protocol": r[2], "port": r[3], "bytes": r[4], "packets": r[5], "flows": r[6]} for r in rows]
    raise HTTPException(404, "Unknown report")


@reports_router.get("/{kind}")
async def report(kind: str, format: str = Query("json", pattern="^(json|csv|preview)$"), tr: TimeRange = Depends(),
                 user: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    if kind not in REPORTS:
        raise HTTPException(404, "Unknown report")
    rows = await build_report(kind, tr, user, db)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M")
    if format == "csv":
        return csv_response(rows, f"nextrace-{kind}-{stamp}.csv")
    if format == "preview":
        return {"report": kind, "name": REPORTS[kind], "rows": len(rows), "items": rows[:200], "start": tr.start, "end": tr.end}
    return json_response({"report": kind, "name": REPORTS[kind], "generated_at": datetime.now(timezone.utc),
                          "period": {"start": tr.start, "end": tr.end}, "rows": rows}, f"nextrace-{kind}-{stamp}.json")


_ = (String, func, HeartbeatSample, Interface, SystemMetric, DNSCheck, DNSServer)
