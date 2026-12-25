"""LAN discovery endpoints: visibility diagnostics, discovery health, Scan Now, manual topology links."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import get_session
from ..models import Device, DeviceLink, DiscoveryScan, IPAddress, IPConflict, PassiveObservation, Setting, Subnet, User
from ..security import audit, limiter, require_operator, require_viewer
from ..services import discovery, discovery_health, netinfo
from ..services.alerting import emit_event
from ..services.settings_store import get_section
from ..services.validation import validate_scan_range
from .common import to_dict

router = APIRouter(prefix="/api/discovery", tags=["discovery"])
links_router = APIRouter(prefix="/api/topology/links", tags=["topology"])

SWITCH_TYPES = ("switch", "managed_switch")


@router.get("/diagnostics")
async def diagnostics_view(active: bool = True, user: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    """Can discovery see the physical LAN? Live checks from the API process plus the worker's last report.

    The worker runs the scans, so its report is the authoritative one; both run in identically configured containers
    in the shipped docker-compose.yml.
    """
    if active:
        limiter.check(f"discovery-diag:{user.id}", 20, 60)
    cfg = await get_section(db, "discovery")
    api_report = await discovery_health.run(cfg.get("lan_interface") or None, active=active)
    row = (await db.execute(select(Setting).where(Setting.key == "_discovery_health"))).scalar_one_or_none()
    worker = row.value if row else None
    stale = None
    if worker and worker.get("checked_at"):
        age = (datetime.now(timezone.utc) - datetime.fromisoformat(worker["checked_at"])).total_seconds()
        stale = age > 900
    return {"api": api_report, "worker": worker, "worker_stale": stale,
            "note": None if worker else "The worker has not reported yet (it checks every 5 minutes after start)."}


async def discovery_summary(db: AsyncSession) -> dict:
    """Discovery metrics, kept separate from device health."""
    now = datetime.now(timezone.utc)
    cfg = await get_section(db, "discovery")
    new_since = now - timedelta(hours=float(cfg.get("new_device_hours") or 24))
    day_start = now.replace(hour=0, minute=0, second=0, microsecond=0)

    async def count(*where) -> int:
        return (await db.execute(select(func.count()).select_from(Device).where(*where))).scalar() or 0

    last = (await db.execute(select(DiscoveryScan).where(DiscoveryScan.status.in_(["completed", "partial"]))
                             .order_by(DiscoveryScan.finished_at.desc()).limit(1))).scalar_one_or_none()
    last_any = (await db.execute(select(DiscoveryScan).order_by(DiscoveryScan.created_at.desc()).limit(1))).scalar_one_or_none()
    running = (await db.execute(select(DiscoveryScan).where(DiscoveryScan.status.in_(["queued", "running"]))
                                .order_by(DiscoveryScan.id))).scalars().all()
    failed_24h = (await db.execute(select(func.count()).select_from(DiscoveryScan).where(
        DiscoveryScan.status == "failed", DiscoveryScan.created_at >= now - timedelta(hours=24)))).scalar()
    row = (await db.execute(select(Setting).where(Setting.key == "_discovery_health"))).scalar_one_or_none()
    health = row.value if row else None
    switch_q = Device.device_type.in_(SWITCH_TYPES)
    unmanaged_q = or_(Device.management_mode == "unmanaged", Device.inventory_only.is_(True))
    # discovery health: the scanner itself, never the devices
    reasons = []
    level = "ok"
    if health is None:
        level, reasons = "unknown", ["The worker has not reported discovery visibility yet"]
    elif health.get("status") == "fail":
        level = "fail"
        reasons += [c["title"] + ": " + c["message"] for c in health.get("checks", []) if c["status"] == "fail"][:3]
    elif health.get("status") == "warn":
        level = "warn"
        reasons += [c["title"] + ": " + c["message"] for c in health.get("checks", []) if c["status"] == "warn"][:3]
    if last is None:
        reasons.append("No discovery scan has completed yet")
        level = "warn" if level == "ok" else level
    elif cfg.get("auto_scan_enabled") and now - last.finished_at > timedelta(minutes=3 * float(cfg["auto_scan_interval_minutes"]) + 15):
        reasons.append(f"Last successful scan was {int((now - last.finished_at).total_seconds() // 60)} minutes ago")
        level = "warn" if level == "ok" else level
    if failed_24h:
        reasons.append(f"{failed_24h} scan(s) failed in the last 24 h")
        level = "warn" if level == "ok" else level
    return {
        "total": await count(Device.inventory_only.is_(False)),
        "online": await count(Device.status == "online"),
        "offline": await count(Device.status == "offline"),
        "unknown_status": await count(Device.status == "unknown"),
        "new": await count(Device.first_seen >= new_since),
        "new_window_hours": cfg.get("new_device_hours"),
        "unknown_type": await count(Device.device_type == "unknown", Device.inventory_only.is_(False)),
        "managed_switches": await count(switch_q, Device.management_mode == "managed", Device.inventory_only.is_(False)),
        "unmanaged_switches": await count(switch_q, unmanaged_q),
        "inventory_only": await count(Device.inventory_only.is_(True)),
        "discovered_today": await count(Device.first_seen >= day_start, Device.origin == "discovery"),
        "ip_conflicts": (await db.execute(select(func.count()).select_from(IPConflict).where(IPConflict.status == "active"))).scalar(),
        "active_addresses": (await db.execute(select(func.count()).select_from(IPAddress).where(IPAddress.status == "online"))).scalar(),
        "last_discovery": last.finished_at if last else None,
        "last_scan": to_dict(last) if last else None,
        "last_attempt": {"id": last_any.id, "status": last_any.status, "created_at": last_any.created_at, "mode": last_any.mode} if last_any else None,
        "running": [{"id": s.id, "targets": s.targets, "status": s.status, "progress": s.progress, "phase": s.phase, "mode": s.mode}
                    for s in running],
        "failed_24h": failed_24h,
        "health": {"level": level, "reasons": reasons, "headline": health.get("headline") if health else None,
                   "checked_at": health.get("checked_at") if health else None,
                   "lan": {k: (health.get("lan") or {}).get(k) for k in ("interface", "cidr", "ip", "network_mode", "gateway")} if health else None,
                   "passive": health.get("passive") if health else None},
        "auto": {"enabled": cfg.get("auto_scan_enabled"), "interval_minutes": cfg.get("auto_scan_interval_minutes"),
                 "full_interval_hours": cfg.get("full_scan_interval_hours")},
    }


@router.get("/summary")
async def summary_view(_: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    return await discovery_summary(db)


class ScanNowIn(BaseModel):
    mode: str = Field("full", pattern="^(full|incremental)$")
    subnet_id: int | None = None


@router.post("/scan-now")
async def scan_now(body: ScanNowIn, request: Request, user: User = Depends(require_operator), db: AsyncSession = Depends(get_session)):
    """Scan the monitoring host's LAN (or a given subnet) now. Never queues a second scan over an overlapping range."""
    limiter.check(f"scan:{user.id}", 10, 600)
    cfg = await get_section(db, "discovery")
    if body.subnet_id:
        sn = await db.get(Subnet, body.subnet_id)
        if not sn:
            raise HTTPException(404, "Subnet not found")
    else:
        lan = await netinfo.lan_context(cfg.get("lan_interface") or None)
        if not lan.get("cidr"):
            raise HTTPException(409, "No physical LAN interface is visible to NexTrace: " + (lan.get("reason") or "unknown")
                                + ". Open Discovery > Diagnostics for details.")
        sn = (await db.execute(select(Subnet).where(Subnet.cidr == lan["cidr"]))).scalar_one_or_none()
        if sn is None:
            sn = Subnet(name=f"LAN {lan['interface']} ({lan['cidr']})", cidr=lan["cidr"], interface=lan["interface"],
                        gateway=lan.get("gateway") if lan.get("gateway_on_lan") else None, auto_detected=True,
                        description=f"Physical LAN of the monitoring host ({lan['interface']}, {lan['ip']})")
            db.add(sn)
            await db.flush()
    validate_scan_range(sn.cidr, cfg["allow_public"], cfg["max_hosts"])
    duplicate = await discovery.find_active(db, sn.cidr) is not None
    scan = await discovery.create_scan(db, sn.cidr, sn.scan_methods or cfg["default_methods"], sn.id, user.username, mode=body.mode)
    await audit(db, "discovery_started", user, sn.cidr, {"mode": body.mode, "scan_id": scan.id, "duplicate": duplicate}, request)
    await db.commit()
    return {**to_dict(scan), "duplicate": duplicate,
            "message": f"A scan of {scan.targets} is already {scan.status} (#{scan.id})" if duplicate else f"{body.mode.capitalize()} scan queued"}


@router.get("/passive")
async def passive_observations(kind: str | None = None, _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    q = select(PassiveObservation)
    if kind:
        q = q.where(PassiveObservation.kind == kind)
    return [to_dict(r) for r in (await db.execute(q.order_by(PassiveObservation.last_seen.desc()).limit(1000))).scalars()]


# --------------------------------------------------------------------------- manual topology links
class LinkIn(BaseModel):
    parent_id: int
    child_ids: list[int] = Field(min_length=1, max_length=500)
    verified: bool = False
    parent_port: str | None = Field(None, max_length=64)
    child_port: str | None = Field(None, max_length=64)
    note: str | None = Field(None, max_length=255)
    replace_parent: bool = True  # an endpoint hangs off one switch: move it if it was attached elsewhere


class LinkPatch(BaseModel):
    verified: bool | None = None
    parent_port: str | None = Field(None, max_length=64)
    child_port: str | None = Field(None, max_length=64)
    note: str | None = Field(None, max_length=255)


def _link_out(l: DeviceLink, names: dict[int, Device]) -> dict:
    p, c = names.get(l.parent_id), names.get(l.child_id)
    return {**to_dict(l), "parent_name": p.name if p else None, "child_name": c.name if c else None,
            "child_ip": c.ip if c else None, "child_mac": c.mac if c else None,
            "confidence": "confirmed" if l.verified else "inferred"}


@links_router.get("")
async def list_links(device_id: int | None = None, _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    q = select(DeviceLink)
    if device_id:
        q = q.where(or_(DeviceLink.parent_id == device_id, DeviceLink.child_id == device_id))
    rows = (await db.execute(q.order_by(DeviceLink.id))).scalars().all()
    ids = {i for l in rows for i in (l.parent_id, l.child_id)}
    names = {d.id: d for d in (await db.execute(select(Device).where(Device.id.in_(ids or [0])))).scalars()}
    return [_link_out(l, names) for l in rows]


@links_router.post("")
async def create_links(body: LinkIn, request: Request, user: User = Depends(require_operator), db: AsyncSession = Depends(get_session)):
    parent = await db.get(Device, body.parent_id)
    if not parent:
        raise HTTPException(404, "Parent device not found")
    if body.verified and len(body.child_ids) > 1:
        raise HTTPException(400, "Mark links as physically verified one at a time, after checking each cable")
    created, moved, skipped = [], [], []
    for cid in dict.fromkeys(body.child_ids):
        if cid == parent.id:
            skipped.append(cid)
            continue
        child = await db.get(Device, cid)
        if not child:
            skipped.append(cid)
            continue
        # no cycles: the child must not be an ancestor of the parent
        anc, seen = parent.id, set()
        cyc = False
        while anc and anc not in seen:
            seen.add(anc)
            up = (await db.execute(select(DeviceLink.parent_id).where(DeviceLink.child_id == anc).limit(1))).scalar()
            if up == cid:
                cyc = True
                break
            anc = up
        if cyc:
            raise HTTPException(400, f"{child.name} is upstream of {parent.name}; that link would create a loop")
        existing = (await db.execute(select(DeviceLink).where(DeviceLink.child_id == cid))).scalars().all()
        if any(e.parent_id == parent.id for e in existing):
            skipped.append(cid)
            continue
        if existing and body.replace_parent:
            for e in existing:
                await db.delete(e)
            moved.append(cid)
        db.add(DeviceLink(parent_id=parent.id, child_id=cid, verified=body.verified, parent_port=body.parent_port,
                          child_port=body.child_port, note=body.note, created_by=user.username))
        if body.verified and not child.connection_type:
            child.connection_type = "wired"
        created.append(cid)
    await db.flush()
    if created:
        await emit_event(db, "topology_links_changed",
                         f"{user.username} attached {len(created)} device(s) to {parent.name}"
                         f"{' (physically verified)' if body.verified else ' (manual, unverified)'}",
                         device_id=parent.id, details={"children": created, "moved": moved})
    await audit(db, "topology_links_created", user, parent.name, {"children": created, "moved": moved, "verified": body.verified}, request)
    from ..services import topology

    await topology.build(db)
    await db.commit()
    return {"created": created, "moved": moved, "skipped": skipped}


@links_router.patch("/{link_id}")
async def patch_link(link_id: int, body: LinkPatch, request: Request, user: User = Depends(require_operator),
                     db: AsyncSession = Depends(get_session)):
    l = await db.get(DeviceLink, link_id)
    if not l:
        raise HTTPException(404, "Link not found")
    data = body.model_dump(exclude_unset=True)
    for k, v in data.items():
        setattr(l, k, v)
    if data.get("verified"):
        l.note = (l.note + " · " if l.note else "") + f"verified by {user.username} {datetime.now(timezone.utc):%Y-%m-%d}"
    await audit(db, "topology_link_updated", user, str(link_id), {k: str(v) for k, v in data.items()}, request)
    from ..services import topology

    await topology.build(db)
    await db.commit()
    return to_dict(l)


@links_router.delete("/{link_id}")
async def delete_link(link_id: int, request: Request, user: User = Depends(require_operator), db: AsyncSession = Depends(get_session)):
    l = await db.get(DeviceLink, link_id)
    if not l:
        raise HTTPException(404, "Link not found")
    await db.delete(l)
    await audit(db, "topology_link_deleted", user, str(link_id), None, request)
    from ..services import topology

    await db.flush()
    await topology.build(db)
    await db.commit()
    return {"ok": True}
