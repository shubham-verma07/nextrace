from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import get_settings
from ..db import get_session
from ..models import User
from ..security import audit, require_admin, require_viewer
from ..services import arpscan
from ..services.alerting import emit_event
from ..services.proc import in_container, monitoring_scope, which
from ..services.settings_store import DEFAULTS, LIMITS, get_all, update_section

router = APIRouter(prefix="/api/settings", tags=["settings"])


@router.get("")
async def get_settings_all(_: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    s = get_settings()
    return {
        "sections": await get_all(db),
        "limits": {f"{a}.{b}": v for (a, b), v in LIMITS.items()},
        "runtime": {
            "host_monitoring": s.host_monitoring,
            "monitoring_scope": monitoring_scope(),
            "in_container": in_container(),
            "docker_enabled": s.docker_enabled,
            "arp_raw_socket": arpscan.can_arp_scan(),
            "tools": {t: bool(which(t)) for t in ("ping", "traceroute", "tracepath", "ip", "nmap", "ethtool", "mtr", "iw", "nmcli")},
            "dhcp_lease_files": [f for f in s.dhcp_lease_files.split(",") if f.strip()],
            "session_hours": s.session_hours,
            "cookie_secure": s.cookie_secure,
        },
    }


@router.put("/{section}")
async def put_section(section: str, body: dict, request: Request, user: User = Depends(require_admin), db: AsyncSession = Depends(get_session)):
    if section not in DEFAULTS:
        raise HTTPException(404, "Unknown settings section")
    if section == "flows":
        await _check_flow_config(db, body)
    try:
        result = await update_section(db, section, body)
    except ValueError as e:
        raise HTTPException(400, str(e))
    await audit(db, "settings_updated", user, section, body, request)
    await emit_event(db, "monitoring_config_changed", f"Settings '{section}' changed by {user.username}", details={k: str(v) for k, v in body.items()})
    await db.commit()
    return result


async def _check_flow_config(db: AsyncSession, body: dict) -> None:
    """Refuse flow settings the worker cannot bind, with an explanation, instead of saving them and failing later.

    The address must exist in the *worker's* network namespace. The worker reports its addresses in the
    ``_flows_runtime`` row; with the default host-networked Compose file they equal the API's own.
    """
    from sqlalchemy import select

    from ..models import Setting
    from ..services.flows import WILDCARDS, local_addresses
    from ..services.settings_store import get_section

    cur = await get_section(db, "flows")
    merged = {**cur, **body}
    if int(merged.get("netflow_port", 0)) == int(merged.get("sflow_port", -1)):
        raise HTTPException(400, "The NetFlow/IPFIX and sFlow ports must be different")
    bind = body.get("bind_address")
    if bind is None or bind in WILDCARDS:
        return
    rt = (await db.execute(select(Setting).where(Setting.key == "_flows_runtime"))).scalar_one_or_none()
    worker_addrs = set((rt.value or {}).get("available_addresses") or []) if rt else set()
    known = worker_addrs or set(local_addresses())
    if known and str(bind) not in known:
        raise HTTPException(400, f"{bind} is not assigned to any interface of the NexTrace worker (it has: {', '.join(sorted(known))}). "
                                 "Use 0.0.0.0 to listen on all interfaces; inside a Docker bridge network the host's LAN IP does not exist.")
