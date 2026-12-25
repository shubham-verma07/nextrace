from __future__ import annotations

import asyncio
import socket
from datetime import datetime, timezone

import psutil
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import get_settings
from ..db import get_session
from ..models import SystemMetric, SystemMetricHourly, User, WorkerStatus
from ..security import ROLES, rate_limit, require_admin, require_operator, require_viewer
from ..services import docker_client, netinfo, sysinfo
from ..services.heartbeat import bucket_seconds
from ..services.settings_store import get_section
from .common import TimeRange, to_dict

router = APIRouter(prefix="/api/system", tags=["system"])
refresh_limit = rate_limit("sysinfo", 120, 60)


@router.get("/overview", dependencies=[Depends(refresh_limit)])
async def overview(_: User = Depends(require_viewer)):
    data = await asyncio.to_thread(sysinfo.system_overview)
    data["docker_enabled"] = get_settings().docker_enabled
    return data


@router.get("/current", dependencies=[Depends(refresh_limit)])
async def current(_: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    latest = (await db.execute(select(SystemMetric).order_by(SystemMetric.ts.desc()).limit(1))).scalar_one_or_none()
    per_core = psutil.cpu_percent(interval=None, percpu=True)
    vm = psutil.virtual_memory()
    return {
        "latest": to_dict(latest) if latest else None,
        "per_core_pct": per_core,
        "memory": {"total": vm.total, "available": vm.available, "used": vm.total - vm.available, "pct": vm.percent,
                   "buffers": getattr(vm, "buffers", None), "cached": getattr(vm, "cached", None)},
        "load_avg": sysinfo.load_avg(),
        "uptime_s": int(datetime.now(timezone.utc).timestamp() - psutil.boot_time()),
    }


@router.get("/metrics")
async def metrics(tr: TimeRange = Depends(), _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    bucket = bucket_seconds(tr.start, tr.end)
    raw_min = (await db.execute(select(func.min(SystemMetric.ts)))).scalar()
    points = []
    if bucket >= 3600 and raw_min and tr.start < raw_min:
        for h in (await db.execute(select(SystemMetricHourly).where(SystemMetricHourly.hour.between(tr.start, raw_min)).order_by(SystemMetricHourly.hour))).scalars():
            points.append({"ts": h.hour, "cpu_pct": h.cpu_avg, "cpu_max": h.cpu_max, "load1": h.load1_avg, "mem_pct": h.mem_avg,
                           "swap_pct": h.swap_avg, "disk_pct": h.disk_avg, "disk_read_bps": h.disk_read_bps_avg,
                           "disk_write_bps": h.disk_write_bps_avg, "net_rx_bps": h.net_rx_bps_avg, "net_tx_bps": h.net_tx_bps_avg})
    rows = (await db.execute(text(
        """
        SELECT date_bin(make_interval(secs => :b), ts, TIMESTAMPTZ '2000-01-01'), avg(cpu_pct), max(cpu_pct), avg(load1), avg(load5),
               avg(load15), avg(mem_pct), avg(swap_pct), avg(disk_pct), avg(disk_read_bps), avg(disk_write_bps),
               avg(disk_read_iops), avg(disk_write_iops), avg(net_rx_bps), avg(net_tx_bps), avg(mem_used)
        FROM system_metrics WHERE ts BETWEEN :s AND :e GROUP BY 1 ORDER BY 1
        """), {"b": bucket, "s": tr.start, "e": tr.end})).all()
    for r in rows:
        points.append({"ts": r[0], "cpu_pct": r[1], "cpu_max": r[2], "load1": r[3], "load5": r[4], "load15": r[5], "mem_pct": r[6],
                       "swap_pct": r[7], "disk_pct": r[8], "disk_read_bps": r[9], "disk_write_bps": r[10], "disk_read_iops": r[11],
                       "disk_write_iops": r[12], "net_rx_bps": r[13], "net_tx_bps": r[14], "mem_used": r[15]})
    return {"start": tr.start, "end": tr.end, "bucket_s": bucket, "points": points}


@router.get("/storage", dependencies=[Depends(refresh_limit)])
async def storage(_: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    fs = await asyncio.to_thread(sysinfo.filesystems)
    disks = await asyncio.to_thread(sysinfo.physical_disks)
    latest = (await db.execute(select(SystemMetric).order_by(SystemMetric.ts.desc()).limit(1))).scalar_one_or_none()
    return {
        "filesystems": fs, "disks": disks, "raid": sysinfo.raid_status(), "health_note": sysinfo.storage_health_note(),
        "io": {"read_bps": latest.disk_read_bps, "write_bps": latest.disk_write_bps, "read_iops": latest.disk_read_iops,
               "write_iops": latest.disk_write_iops, "ts": latest.ts} if latest else None,
        "scope": sysinfo.monitoring_scope(),
    }


@router.get("/interfaces", dependencies=[Depends(refresh_limit)])
async def interfaces(details: bool = False, _: User = Depends(require_viewer)):
    ifs = await netinfo.list_interfaces()
    if details:
        infos = await asyncio.gather(*(netinfo.ethtool_info(i["name"]) for i in ifs if i["type"] in ("ethernet", "wireless")))
        for i, info in zip([i for i in ifs if i["type"] in ("ethernet", "wireless")], infos):
            i["ethtool"] = info
    return ifs


async def _can(db: AsyncSession, user: User, key: str) -> bool:
    if ROLES.get(user.role, 0) >= ROLES["operator"]:
        return True
    sec = await get_section(db, "security")
    return bool(sec.get(key))


@router.get("/connections", dependencies=[Depends(refresh_limit)])
async def connections(user: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    if not await _can(db, user, "viewer_can_see_connections"):
        raise HTTPException(403, "Connection inspection requires the operator role")
    include_proc = ROLES.get(user.role, 0) >= ROLES["admin"]
    rows = await asyncio.to_thread(sysinfo.connections, include_proc)
    return {"process_info": include_proc, "items": rows,
            "note": None if include_proc else "Process names and PIDs are shown to administrators only."}


@router.get("/listening", dependencies=[Depends(refresh_limit)])
async def listening(user: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    """Listening TCP/UDP sockets on the monitoring host, grouped by port, with the likely service."""
    if not await _can(db, user, "viewer_can_see_connections"):
        raise HTTPException(403, "Listening sockets require the operator role")
    from ..services.portscan import PORT_NAMES, RISKY_SERVICES

    include_proc = ROLES.get(user.role, 0) >= ROLES["admin"]
    rows = await asyncio.to_thread(sysinfo.connections, include_proc)
    groups: dict[tuple, dict] = {}
    for r in rows:
        listening_tcp = r["protocol"] == "tcp" and r["state"] == "LISTEN"
        listening_udp = r["protocol"] == "udp" and not r["remote_ip"]
        if not (listening_tcp or listening_udp):
            continue
        key = (r["protocol"], r["local_port"])
        g = groups.setdefault(key, {"protocol": r["protocol"], "port": r["local_port"], "addresses": [], "processes": [],
                                    "service": PORT_NAMES.get(r["local_port"]), "risky": RISKY_SERVICES.get(r["local_port"]),
                                    "scope": "loopback only"})
        if r["local_ip"] not in g["addresses"]:
            g["addresses"].append(r["local_ip"])
        if r["process"] and r["process"] not in g["processes"]:
            g["processes"].append(r["process"])
        if r["local_ip"] not in ("127.0.0.1", "::1") and not (r["local_ip"] or "").startswith("127."):
            g["scope"] = "all interfaces" if r["local_ip"] in ("0.0.0.0", "::") else "specific address"
    items = sorted(groups.values(), key=lambda g: (g["protocol"], g["port"] or 0))
    return {"process_info": include_proc, "items": items,
            "note": None if include_proc else "Process names are shown to administrators only."}


@router.get("/network-config", dependencies=[Depends(refresh_limit)])
async def network_config(_: User = Depends(require_viewer)):
    primary = await netinfo.primary_network()
    routes = await netinfo.routes()
    ifs = await netinfo.list_interfaces()
    defaults = [r for r in routes if r["destination"] == "default" and r["table"] == "main"]
    return {
        "hostname": socket.gethostname(),
        "fqdn": socket.getfqdn(),
        "primary": primary,
        "default_routes": defaults,
        "dns": netinfo.dns_config(),
        "local_addresses": [{"interface": i["name"], **a} for i in ifs for a in i["ipv4"] + i["ipv6"]],
        "interfaces": [{"name": i["name"], "type": i["type"], "status": i["status"], "mac": i["mac"], "mtu": i["mtu"]} for i in ifs],
        "routes_ipv4": [r for r in routes if r["family"] == "ipv4" and r["table"] == "main"],
        "routes_ipv6": [r for r in routes if r["family"] == "ipv6" and r["table"] == "main"],
    }


@router.get("/routes", dependencies=[Depends(refresh_limit)])
async def routes(table: str = Query("main", pattern="^(main|all|local)$"), _: User = Depends(require_viewer)):
    rows = await netinfo.routes()
    return rows if table == "all" else [r for r in rows if r["table"] == table]


@router.get("/neighbors", dependencies=[Depends(refresh_limit)])
async def neighbors(_: User = Depends(require_viewer)):
    from ..services import oui

    rows = await netinfo.neighbors()
    for r in rows:
        r["vendor"] = oui.lookup(r["mac"]) if r.get("mac") else None
    return rows


@router.get("/processes", dependencies=[Depends(refresh_limit)])
async def processes(user: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    if ROLES.get(user.role, 0) < ROLES["admin"]:
        sec = await get_section(db, "security")
        if not sec.get("viewer_can_see_processes") or ROLES.get(user.role, 0) < ROLES["viewer"]:
            raise HTTPException(403, "Process inspection is restricted to administrators")
    include_cmd = ROLES.get(user.role, 0) >= ROLES["admin"]
    rows = await asyncio.to_thread(sysinfo.processes, 500, include_cmd)
    return {"scope": sysinfo.monitoring_scope(), "items": rows, "command_lines": include_cmd}


@router.get("/docker", dependencies=[Depends(refresh_limit)])
async def docker(_: User = Depends(require_operator)):
    if not get_settings().docker_enabled:
        return {"enabled": False, "reason": "Docker integration is disabled (NEXTRACE_DOCKER_ENABLED=false)"}
    try:
        info, containers = await asyncio.gather(docker_client.info(), docker_client.containers())
    except docker_client.DockerUnavailable as e:
        return {"enabled": True, "error": str(e)}
    return {"enabled": True, "info": info, "containers": containers}


@router.get("/docker/{container_id}", dependencies=[Depends(refresh_limit)])
async def docker_inspect(container_id: str, _: User = Depends(require_admin)):
    try:
        return await docker_client.inspect(container_id)
    except docker_client.DockerUnavailable as e:
        raise HTTPException(400, str(e))


@router.get("/worker-status")
async def worker_status(_: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    rows = (await db.execute(select(WorkerStatus).order_by(WorkerStatus.job))).scalars()
    now = datetime.now(timezone.utc)
    return [{**to_dict(r), "age_s": (now - r.last_run).total_seconds() if r.last_run else None} for r in rows]
