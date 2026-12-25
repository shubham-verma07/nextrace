from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import get_settings
from ..db import get_session
from ..models import Device, DiscoveredHost, DiscoveryScan, IPAddress, SNMPCredential, Subnet, User
from ..security import audit, limiter, require_operator, require_viewer
from ..services import arpscan
from ..services.alerting import emit_event
from ..services.discovery import create_scan, find_active
from ..services.proc import which
from ..services.settings_store import get_section
from ..services.validation import validate_scan_range
from .common import to_dict

router = APIRouter(prefix="/api/discovery", tags=["discovery"])
METHODS = {"arp", "icmp", "dns", "mdns", "tcp", "nmap", "snmp", "dhcp"}


@router.get("/capabilities")
async def capabilities(_: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    cfg = await get_section(db, "discovery")
    creds = (await db.execute(select(func.count()).select_from(SNMPCredential))).scalar()
    return {
        "arp_raw_socket": arpscan.can_arp_scan(),
        "nmap": bool(which("nmap")),
        "ping": bool(which("ping")),
        "dhcp_lease_files": [f for f in get_settings().dhcp_lease_files.split(",") if f.strip()],
        "snmp_credentials": creds,
        "snmp_credentials_selected": len(cfg.get("snmp_credential_ids") or []),
        "settings": cfg,
        "methods": sorted(METHODS),
        "modes": ["full", "incremental"],
    }


class ScanIn(BaseModel):
    cidr: str | None = None
    subnet_id: int | None = None
    methods: list[str] | None = None
    mode: str = Field("full", pattern="^(full|incremental)$")


@router.post("/scans")
async def start_scan(body: ScanIn, request: Request, user: User = Depends(require_operator), db: AsyncSession = Depends(get_session)):
    limiter.check(f"scan:{user.id}", 10, 600)
    cfg = await get_section(db, "discovery")
    subnet = None
    if body.subnet_id:
        subnet = await db.get(Subnet, body.subnet_id)
        if not subnet:
            raise HTTPException(404, "Subnet not found")
        cidr = subnet.cidr
    elif body.cidr:
        cidr = body.cidr
    else:
        raise HTTPException(400, "Provide a subnet_id or a CIDR")
    net = validate_scan_range(cidr, cfg["allow_public"], cfg["max_hosts"])
    methods = body.methods or (subnet.scan_methods if subnet and subnet.scan_methods else cfg["default_methods"])
    if not set(methods) <= METHODS or not methods:
        raise HTTPException(400, f"methods must be a non-empty subset of {sorted(METHODS)}")
    if subnet is None:
        subnet = (await db.execute(select(Subnet).where(Subnet.cidr == str(net)))).scalar_one_or_none()
    duplicate = await find_active(db, str(net)) is not None
    scan = await create_scan(db, str(net), methods, subnet.id if subnet else None, user.username, mode=body.mode)
    await audit(db, "discovery_started", user, str(net), {"methods": methods, "scan_id": scan.id, "duplicate": duplicate}, request)
    await db.commit()
    return {**to_dict(scan), "duplicate": duplicate}


@router.get("/scans")
async def list_scans(limit: int = 50, _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    rows = (await db.execute(select(DiscoveryScan).order_by(DiscoveryScan.created_at.desc()).limit(min(limit, 200)))).scalars()
    return [to_dict(r) for r in rows]


@router.get("/scans/{scan_id}")
async def get_scan(scan_id: int, _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    scan = await db.get(DiscoveryScan, scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found")
    hosts = (await db.execute(select(DiscoveredHost).where(DiscoveredHost.scan_id == scan_id))).scalars().all()
    hosts.sort(key=lambda h: tuple(int(p) if p.isdigit() else 0 for p in h.ip.replace(":", ".").split(".")))
    return {**to_dict(scan), "hosts": [to_dict(h) for h in hosts]}


@router.post("/scans/{scan_id}/cancel")
async def cancel_scan(scan_id: int, request: Request, user: User = Depends(require_operator), db: AsyncSession = Depends(get_session)):
    scan = await db.get(DiscoveryScan, scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found")
    if scan.status not in ("queued", "running"):
        raise HTTPException(400, f"Scan is already {scan.status}")
    scan.cancel_requested = True
    await audit(db, "discovery_cancelled", user, scan.targets, {"scan_id": scan_id}, request)
    await db.commit()
    return {"ok": True}


class ImportIn(BaseModel):
    host_ids: list[int] = Field(min_length=1, max_length=1000)
    device_type: str | None = None
    monitor_enabled: bool = True
    monitor_method: str = Field("icmp", pattern="^(icmp|tcp|http|https)$")


@router.post("/scans/{scan_id}/import")
async def import_hosts(scan_id: int, body: ImportIn, request: Request, user: User = Depends(require_operator), db: AsyncSession = Depends(get_session)):
    hosts = (
        await db.execute(select(DiscoveredHost).where(DiscoveredHost.scan_id == scan_id, DiscoveredHost.id.in_(body.host_ids)))
    ).scalars().all()
    mon = await get_section(db, "monitoring")
    created, skipped = [], []
    for h in hosts:
        existing = (await db.execute(select(Device).where(Device.ip == h.ip))).scalars().first()
        if existing is None and h.mac:
            existing = (await db.execute(select(Device).where(Device.mac == h.mac))).scalars().first()
        if existing and body.monitor_enabled and not existing.monitor_enabled and not existing.inventory_only and existing.ip:
            # importing a discovery-tracked device: switch it to heartbeat monitoring as requested
            existing.monitor_enabled, existing.monitor_method, existing.discovery_tracked = True, body.monitor_method, False
            existing.status, existing.next_check = "unknown", None
        if existing:
            h.imported, h.device_id = True, existing.id
            skipped.append(h.ip)
            continue
        ipr = (await db.execute(select(IPAddress).where(IPAddress.ip == h.ip))).scalar_one_or_none()
        d = Device(
            name=h.hostname or h.ip, ip=h.ip, mac=h.mac, vendor=h.vendor,
            device_type=body.device_type or h.device_type, subnet_id=ipr.subnet_id if ipr else None,
            last_seen=h.seen_at, monitor_enabled=body.monitor_enabled, monitor_method=body.monitor_method, origin="import",
            discovery_tracked=not body.monitor_enabled, identity_source="mac" if h.mac else "ip",
            monitor_interval_s=mon["default_heartbeat_interval_s"],
        )
        db.add(d)
        await db.flush()
        h.imported, h.device_id = True, d.id
        if ipr:
            ipr.device_id = d.id
        created.append(h.ip)
    if created:
        await emit_event(db, "devices_imported", f"{len(created)} discovered devices imported into inventory by {user.username}",
                         details={"ips": created[:100]})
    await audit(db, "discovery_import", user, None, {"scan_id": scan_id, "created": created, "skipped": skipped}, request)
    await db.commit()
    return {"created": created, "skipped": skipped, "at": datetime.now(timezone.utc)}


# --------------------------------------------------------------------------- imported DHCP leases
class LeaseImportIn(BaseModel):
    text: str = Field(..., max_length=512 * 1024)
    source: str = Field("router", max_length=64)
    replace: bool = True


@router.get("/dhcp-leases")
async def list_leases(_: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    from ..models import DhcpLease
    from ..services.dhcp_import import DEFAULT_VALIDITY, lease_valid

    now = datetime.now(timezone.utc)
    rows = (await db.execute(select(DhcpLease).order_by(DhcpLease.source, DhcpLease.ip))).scalars().all()
    macs = {r.mac for r in rows if r.mac}
    devs = {d.mac: d for d in (await db.execute(select(Device).where(Device.mac.in_(macs)))).scalars()} if macs else {}
    out = []
    for r in rows:
        d = devs.get(r.mac)
        out.append({**to_dict(r), "valid": lease_valid(r, now), "device_id": d.id if d else None, "device_name": d.name if d else None,
                    "device_ip": d.ip if d else None, "ip_differs": bool(d and d.ip and d.ip != r.ip)})
    return {"leases": out, "default_validity_h": int(DEFAULT_VALIDITY.total_seconds() // 3600),
            "lease_files": [f for f in get_settings().dhcp_lease_files.split(",") if f.strip()]}


@router.post("/dhcp-leases/import")
async def import_dhcp_leases(body: LeaseImportIn, request: Request, user: User = Depends(require_operator), db: AsyncSession = Depends(get_session)):
    from ..services.dhcp_import import LeaseParseError, import_leases

    try:
        res = await import_leases(db, body.text, body.source, user.username, body.replace)
    except LeaseParseError as e:
        raise HTTPException(400, str(e))
    await audit(db, "dhcp_leases_imported", user, res["source"], {"count": res["imported"]}, request)
    await db.commit()
    return res


@router.delete("/dhcp-leases")
async def clear_dhcp_leases(request: Request, source: str | None = None, user: User = Depends(require_operator), db: AsyncSession = Depends(get_session)):
    from sqlalchemy import delete

    from ..models import DhcpLease

    q = delete(DhcpLease) if not source else delete(DhcpLease).where(DhcpLease.source == source)
    n = (await db.execute(q)).rowcount
    await audit(db, "dhcp_leases_cleared", user, source or "all", {"count": n}, request)
    await db.commit()
    return {"deleted": n}
