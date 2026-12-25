from __future__ import annotations

import asyncio
import platform
from datetime import datetime, timedelta, timezone

import psutil
from fastapi import APIRouter, Depends
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import get_session
from ..models import Alert, Device, Event, Interface, IPAddress, Outage, SystemMetric, User, WorkerStatus
from ..security import require_viewer
from ..services import netinfo, sysinfo
from ..services.settings_store import get_section
from .common import to_dict
from .ipam import summary as ipam_summary
from .lan import discovery_summary

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])

JOB_EXPECTED = {"discovery_scheduler": 180, "heartbeat": 30, "system_metrics": 120, "host_interfaces": 180, "notifier": 60, "discovery": 60, "port_scanner": 60,
                "flow_collector": 180, "endpoint_rollup": 300}


async def worker_health(db: AsyncSession) -> dict:
    now = datetime.now(timezone.utc)
    rows = {r.job: r for r in (await db.execute(select(WorkerStatus))).scalars()}
    stale = []
    for job, max_age in JOB_EXPECTED.items():
        r = rows.get(job)
        if r is None or r.last_run is None or (now - r.last_run).total_seconds() > max_age:
            stale.append(job)
    failing = [j for j, r in rows.items() if r.last_error_at and (not r.last_success or r.last_error_at > r.last_success)]
    last = max((r.last_run for r in rows.values() if r.last_run), default=None)
    status = "ok" if not stale and not failing else ("down" if len(stale) >= 3 or not rows else "degraded")
    return {"status": status, "stale_jobs": stale, "failing_jobs": failing, "last_activity": last}


@router.get("")
async def dashboard(user: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    now = datetime.now(timezone.utc)
    mon = await get_section(db, "monitoring")
    by_status = dict((await db.execute(select(Device.status, func.count()).group_by(Device.status))).all())
    by_type = dict((await db.execute(select(Device.device_type, func.count()).group_by(Device.device_type))).all())
    total_devices = sum(by_status.values())

    primary = await netinfo.primary_network()
    gw_dev = None
    if mon.get("gateway_device_id"):
        gw_dev = await db.get(Device, mon["gateway_device_id"])
    if gw_dev is None:
        gw_dev = (await db.execute(select(Device).where(Device.is_gateway.is_(True)).limit(1))).scalar_one_or_none()
    if gw_dev is None and primary.get("gateway"):
        gw_dev = (await db.execute(select(Device).where(Device.ip == primary["gateway"]).limit(1))).scalar_one_or_none()

    lat = (
        await db.execute(text(
            """SELECT avg(latency_ms), avg(loss_pct), count(*) FROM heartbeat_samples
               WHERE ts > now() - interval '5 minutes' AND result <> 'error'"""
        ))
    ).one()
    trend = (
        await db.execute(text(
            """SELECT date_bin('10 minutes', ts, TIMESTAMPTZ '2000-01-01') b, avg(latency_ms), avg(loss_pct),
                      count(*) FILTER (WHERE result='down'), count(*) FILTER (WHERE result <> 'error')
               FROM heartbeat_samples WHERE ts > now() - interval '24 hours' GROUP BY 1 ORDER BY 1"""
        ))
    ).all()

    main_if = None
    if primary.get("interface"):
        main_if = (await db.execute(select(Interface).where(Interface.source == "host", Interface.name == primary["interface"]))).scalar_one_or_none()
    bw_trend = []
    if main_if:
        bw_trend = [
            {"ts": r[0], "rx_bps": r[1], "tx_bps": r[2]}
            for r in (await db.execute(text(
                """SELECT date_bin('10 minutes', ts, TIMESTAMPTZ '2000-01-01'), avg(rx_bps), avg(tx_bps)
                   FROM traffic_samples WHERE interface_id = :i AND ts > now() - interval '24 hours' GROUP BY 1 ORDER BY 1"""
            ), {"i": main_if.id})).all()
        ]
    sys_trend = [
        {"ts": r[0], "cpu_pct": r[1], "mem_pct": r[2], "disk_pct": r[3]}
        for r in (await db.execute(text(
            """SELECT date_bin('10 minutes', ts, TIMESTAMPTZ '2000-01-01'), avg(cpu_pct), avg(mem_pct), avg(disk_pct)
               FROM system_metrics WHERE ts > now() - interval '24 hours' GROUP BY 1 ORDER BY 1"""
        ))).all()
    ]
    latest_sys = (await db.execute(select(SystemMetric).order_by(SystemMetric.ts.desc()).limit(1))).scalar_one_or_none()

    outages = (await db.execute(select(Outage, Device.name, Device.ip).join(Device, Device.id == Outage.device_id)
                                .order_by(Outage.started_at.desc()).limit(8))).all()
    events = (await db.execute(select(Event).order_by(Event.ts.desc()).limit(12))).scalars().all()
    crit = (await db.execute(select(Alert).where(Alert.status != "resolved").order_by(Alert.severity.desc(), Alert.last_triggered.desc()).limit(10))).scalars().all()
    open_counts = dict((await db.execute(select(Alert.severity, func.count()).where(Alert.status != "resolved").group_by(Alert.severity))).all())
    recent_ips = (await db.execute(select(IPAddress).where(IPAddress.first_seen.is_not(None)).order_by(IPAddress.first_seen.desc()).limit(8))).scalars().all()
    if_rows = (await db.execute(select(Interface).where(Interface.monitored.is_(True)))).scalars().all()
    ifs_up = sum(1 for i in if_rows if i.oper_status == "up")
    ifs_down = [{"id": i.id, "name": i.name, "device_id": i.device_id, "source": i.source, "status": i.oper_status} for i in if_rows if i.oper_status not in ("up", None)]

    ipam = await ipam_summary(user, db)
    wh = await worker_health(db)

    # Overall health: derived from concrete conditions, each one listed as a reason
    reasons = []
    level = "healthy"
    if wh["status"] != "ok":
        reasons.append(f"Monitoring worker {wh['status']}: {', '.join(wh['stale_jobs'] + wh['failing_jobs'])}")
        level = "degraded"
    if gw_dev and gw_dev.status == "offline":
        reasons.append(f"Gateway {gw_dev.name} is offline")
        level = "critical"
    if open_counts.get("critical"):
        reasons.append(f"{open_counts['critical']} critical alert(s) open")
        level = "critical"
    if by_status.get("offline"):
        reasons.append(f"{by_status['offline']} device(s) offline")
        if level == "healthy":
            level = "degraded"
    if by_status.get("warning"):
        reasons.append(f"{by_status['warning']} device(s) degraded (latency/loss)")
        if level == "healthy":
            level = "degraded"
    if ipam["active_conflicts"]:
        reasons.append(f"{ipam['active_conflicts']} IP conflict(s)")
        if level == "healthy":
            level = "degraded"
    if total_devices == 0:
        level = "unknown"
        reasons.append("No devices are monitored yet")

    vm = psutil.virtual_memory()
    osr = await asyncio.to_thread(sysinfo.system_overview)
    return {
        "generated_at": now,
        "health": {"level": level, "reasons": reasons},
        "devices": {
            "total": total_devices, "online": by_status.get("online", 0), "offline": by_status.get("offline", 0),
            "warning": by_status.get("warning", 0), "unknown": by_status.get("unknown", 0), "disabled": by_status.get("disabled", 0),
            "inventory_only": by_status.get("inventory_only", 0), "by_type": by_type,
        },
        "ipam": ipam,
        # discovery health (the scanner) is reported separately from device health (the network)
        "discovery": await discovery_summary(db),
        "gateway": {
            "ip": primary.get("gateway"),
            "device_id": gw_dev.id if gw_dev else None,
            "name": gw_dev.name if gw_dev else None,
            "status": gw_dev.status if gw_dev else None,
            "latency_ms": gw_dev.last_latency_ms if gw_dev else None,
            "loss_pct": gw_dev.last_loss_pct if gw_dev else None,
            "monitored": bool(gw_dev and gw_dev.monitor_enabled),
        },
        "traffic": {
            "interface": primary.get("interface"),
            "download_bps": main_if.rx_bps if main_if else None,
            "upload_bps": main_if.tx_bps if main_if else None,
            "last_collection": main_if.last_polled if main_if else None,
            "trend": bw_trend,
        },
        "latency": {
            "avg_ms_5m": round(lat[0], 2) if lat[0] is not None else None,
            "loss_pct_5m": round(lat[1], 2) if lat[1] is not None else None,
            "samples_5m": lat[2],
            "trend": [{"ts": r[0], "avg_ms": r[1], "loss_pct": r[2], "down": r[3], "samples": r[4]} for r in trend],
        },
        "system": {
            "cpu_pct": latest_sys.cpu_pct if latest_sys else psutil.cpu_percent(None),
            "mem_pct": latest_sys.mem_pct if latest_sys else vm.percent,
            "disk_pct": latest_sys.disk_pct if latest_sys else None,
            "swap_pct": latest_sys.swap_pct if latest_sys else None,
            "load1": latest_sys.load1 if latest_sys else None,
            "trend": sys_trend,
            "scope": sysinfo.monitoring_scope(),
        },
        "interfaces": {"monitored": len(if_rows), "up": ifs_up, "down": ifs_down},
        "host": {
            "hostname": osr["hostname"], "ip": primary.get("ip"), "interface": primary.get("interface"),
            "subnet": primary.get("subnet"), "gateway": primary.get("gateway"), "dns_servers": primary.get("dns_servers"),
            "os": osr["os"], "kernel": osr["kernel"], "uptime_s": osr["uptime_s"], "arch": platform.machine(),
            "worker": wh,
        },
        "recent_outages": [
            {"device_id": o.device_id, "device": n, "ip": ip, "start": o.started_at, "end": o.ended_at,
             "duration_s": ((o.ended_at or now) - o.started_at).total_seconds(), "cause": o.cause}
            for o, n, ip in outages
        ],
        "recent_events": [to_dict(e) for e in events],
        "open_alerts": {"counts": open_counts, "items": [to_dict(a) for a in crit]},
        "recent_discoveries": [{"ip": r.ip, "mac": r.mac, "hostname": r.hostname, "vendor": r.vendor, "first_seen": r.first_seen,
                                "status": r.status, "device_id": r.device_id} for r in recent_ips],
    }


_ = timedelta
