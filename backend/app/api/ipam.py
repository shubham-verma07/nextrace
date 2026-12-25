from __future__ import annotations

import ipaddress
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import String, cast, func, or_, select
from sqlalchemy.dialects.postgresql import INET
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import get_session
from ..models import Device, DiscoveryScan, IPAddress, IPConflict, IPHistory, Subnet, User
from ..security import audit, require_operator, require_viewer
from ..services import netinfo
from ..services.alerting import emit_event, resolve_alert
from ..services.discovery import refresh_ip_statuses
from ..services.subnetcalc import usable_hosts
from ..services.validation import normalize_mac, parse_cidr, parse_ip
from .common import csv_response, page_params, to_dict

router = APIRouter(prefix="/api/ipam", tags=["ipam"])

from ..services.fingerprint import DEVICE_TYPES  # noqa: E402  (single source of truth for classification categories)


async def reassign_subnets(db: AsyncSession) -> None:
    """Attach every IP record to the most specific subnet that contains it."""
    subnets = [(s.id, ipaddress.ip_network(s.cidr)) for s in (await db.execute(select(Subnet))).scalars()]
    subnets.sort(key=lambda x: -x[1].prefixlen)
    for rec in (await db.execute(select(IPAddress))).scalars():
        a = ipaddress.ip_address(rec.ip)
        sid = next((i for i, n in subnets if a.version == n.version and a in n), None)
        if rec.subnet_id != sid:
            rec.subnet_id = sid
    for d in (await db.execute(select(Device))).scalars():
        try:
            a = ipaddress.ip_address(d.ip)
        except ValueError:
            continue
        sid = next((i for i, n in subnets if a.version == n.version and a in n), None)
        if d.subnet_id != sid:
            d.subnet_id = sid


async def _reliability(db: AsyncSession, subnet: Subnet) -> tuple[bool, str]:
    scan = (
        await db.execute(
            select(DiscoveryScan).where(DiscoveryScan.subnet_id == subnet.id, DiscoveryScan.status == "completed")
            .order_by(DiscoveryScan.finished_at.desc()).limit(1)
        )
    ).scalar_one_or_none()
    if scan is None:
        return False, "No completed discovery scan yet"
    arp_ok = "arp" in scan.methods and not any("ARP sweep skipped" in w for w in (scan.warnings or []))
    if arp_ok:
        return True, f"Active ARP sweep on {scan.finished_at:%Y-%m-%d %H:%M} UTC (hosts cannot hide from ARP on a local segment)"
    return False, "Last scan used ICMP/TCP only; silent hosts may exist, so free addresses are not reported as available"


async def subnet_stats(db: AsyncSession, s: Subnet) -> dict:
    net = ipaddress.ip_network(s.cidr)
    counts = dict(
        (await db.execute(select(IPAddress.status, func.count()).where(IPAddress.subnet_id == s.id).group_by(IPAddress.status))).all()
    )
    reserved = (await db.execute(select(func.count()).select_from(IPAddress).where(IPAddress.subnet_id == s.id, IPAddress.reserved.is_(True)))).scalar()
    assign = dict((await db.execute(select(IPAddress.assignment, func.count()).where(IPAddress.subnet_id == s.id).group_by(IPAddress.assignment))).all())
    dhcp_size = None
    if s.dhcp_start and s.dhcp_end:
        try:
            dhcp_size = int(ipaddress.ip_address(s.dhcp_end)) - int(ipaddress.ip_address(s.dhcp_start)) + 1
        except ValueError:
            dhcp_size = None
    devices = (await db.execute(select(func.count()).select_from(Device).where(Device.subnet_id == s.id))).scalar()
    usable = usable_hosts(net)
    online = counts.get("online", 0)
    offline = counts.get("offline", 0)
    used = online + offline
    reserved_only = counts.get("reserved", 0)
    reliable, reason = await _reliability(db, s)
    available = max(0, usable - used - reserved_only - counts.get("unknown", 0)) if reliable else None
    first, last = (str(net.network_address + 1), str(net.broadcast_address - 1)) if net.version == 4 and net.prefixlen < 31 else (str(net.network_address), str(net.broadcast_address))
    return {
        **to_dict(s),
        "network_address": str(net.network_address),
        "subnet_mask": str(net.netmask),
        "broadcast_address": str(net.broadcast_address) if net.version == 4 and net.prefixlen < 31 else None,
        "prefixlen": net.prefixlen,
        "version": net.version,
        "first_usable": first,
        "last_usable": last,
        "total_capacity": net.num_addresses,
        "usable_capacity": usable,
        "detected_devices": devices,
        "online": online,
        "offline": offline,
        "used": used,
        "reserved": reserved,
        "unknown": counts.get("unknown", 0),
        "available": available,
        "available_reliable": reliable,
        "available_note": reason,
        "utilization_pct": round(100 * (used + reserved_only) / usable, 2) if usable else None,
        "static": assign.get("static", 0),
        "dhcp": assign.get("dhcp", 0),
        "dhcp_range_size": dhcp_size,
        "status": "never scanned" if not s.last_scan_at else ("ok" if reliable else "partial visibility"),
    }


# ---------------------------------------------------------------- host network & subnets
@router.get("/host-network")
async def host_network(_: User = Depends(require_viewer)):
    primary = await netinfo.primary_network()
    return {"primary": primary, "connected_subnets": await netinfo.local_subnets(), "dns": netinfo.dns_config()}


@router.post("/subnets/auto-detect")
async def auto_detect(request: Request, user: User = Depends(require_operator), db: AsyncSession = Depends(get_session)):
    primary = await netinfo.primary_network()
    created = []
    existing = set((await db.execute(select(Subnet.cidr))).scalars())
    for s in await netinfo.local_subnets():
        if s["cidr"] in existing:
            continue
        gw = primary.get("gateway") if primary.get("interface") == s["interface"] else None
        sub = Subnet(name=f"{s['interface']} ({s['cidr']})", cidr=s["cidr"], interface=s["interface"], gateway=gw,
                     dns_servers=primary.get("dns_servers") or None, auto_detected=True,
                     description=f"Auto-detected from monitoring host address {s['ip']}")
        db.add(sub)
        created.append(s["cidr"])
    await db.flush()
    await reassign_subnets(db)
    await audit(db, "subnets_autodetected", user, None, {"created": created}, request)
    await db.commit()
    return {"created": created}


class SubnetIn(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    cidr: str
    vlan: int | None = Field(None, ge=1, le=4094)
    gateway: str | None = None
    dns_servers: list[str] | None = None
    description: str | None = Field(None, max_length=2000)
    discovery_enabled: bool = True
    scan_interval_minutes: int | None = Field(None, ge=5, le=10080)
    scan_methods: list[str] | None = None
    dhcp_start: str | None = None
    dhcp_end: str | None = None
    dhcp_server: str | None = None
    domain: str | None = Field(None, max_length=255)


class SubnetPatch(BaseModel):
    name: str | None = Field(None, max_length=128)
    vlan: int | None = Field(None, ge=1, le=4094)
    gateway: str | None = None
    dns_servers: list[str] | None = None
    description: str | None = Field(None, max_length=2000)
    discovery_enabled: bool | None = None
    scan_interval_minutes: int | None = Field(None, ge=5, le=10080)
    scan_methods: list[str] | None = None
    dhcp_start: str | None = None
    dhcp_end: str | None = None
    dhcp_server: str | None = None
    domain: str | None = Field(None, max_length=255)


def _validate_subnet_fields(body, cidr: str | None = None) -> None:
    for f in ("dhcp_start", "dhcp_end", "dhcp_server"):
        v = getattr(body, f, None)
        if v:
            a = parse_ip(v)
            if f != "dhcp_server" and cidr and a not in ipaddress.ip_network(cidr):
                raise HTTPException(400, f"{f.replace('_', ' ')} must be inside {cidr}")
    if getattr(body, "dhcp_start", None) and getattr(body, "dhcp_end", None):
        if parse_ip(body.dhcp_start) > parse_ip(body.dhcp_end):
            raise HTTPException(400, "DHCP range start must not be after its end")
    if body.gateway:
        parse_ip(body.gateway)
    for d in body.dns_servers or []:
        parse_ip(d)
    allowed = {"arp", "icmp", "dns", "mdns", "tcp", "nmap", "snmp", "dhcp"}
    if body.scan_methods and not set(body.scan_methods) <= allowed:
        raise HTTPException(400, f"scan_methods must be a subset of {sorted(allowed)}")


@router.get("/subnets")
async def list_subnets(_: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    subnets = (await db.execute(select(Subnet).order_by(cast(Subnet.cidr, INET)))).scalars().all()
    return [await subnet_stats(db, s) for s in subnets]


@router.post("/subnets")
async def create_subnet(body: SubnetIn, request: Request, user: User = Depends(require_operator), db: AsyncSession = Depends(get_session)):
    net = parse_cidr(body.cidr, strict=False)
    if net.version == 4 and net.prefixlen < 8:
        raise HTTPException(400, "IPv4 subnets must be /8 or smaller")
    if net.version == 6 and net.prefixlen < 48:
        raise HTTPException(400, "IPv6 subnets must be /48 or smaller")
    _validate_subnet_fields(body, str(net))
    cidr = str(net)
    if (await db.execute(select(Subnet).where(Subnet.cidr == cidr))).scalar_one_or_none():
        raise HTTPException(409, f"Subnet {cidr} already exists")
    s = Subnet(**body.model_dump(exclude={"cidr"}), cidr=cidr)
    db.add(s)
    await db.flush()
    await reassign_subnets(db)
    await audit(db, "subnet_created", user, cidr, None, request)
    await db.commit()
    return await subnet_stats(db, s)


@router.get("/subnets/{subnet_id}")
async def get_subnet(subnet_id: int, _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    s = await db.get(Subnet, subnet_id)
    if not s:
        raise HTTPException(404, "Subnet not found")
    return await subnet_stats(db, s)


@router.patch("/subnets/{subnet_id}")
async def update_subnet(subnet_id: int, body: SubnetPatch, request: Request, user: User = Depends(require_operator), db: AsyncSession = Depends(get_session)):
    s = await db.get(Subnet, subnet_id)
    if not s:
        raise HTTPException(404, "Subnet not found")
    _validate_subnet_fields(body, s.cidr)
    data = body.model_dump(exclude_unset=True)
    for k, v in data.items():
        setattr(s, k, v)
    await audit(db, "subnet_updated", user, s.cidr, data, request)
    await emit_event(db, "monitoring_config_changed", f"Subnet {s.cidr} settings changed by {user.username}", subnet_id=s.id, details=data)
    await db.commit()
    return await subnet_stats(db, s)


@router.delete("/subnets/{subnet_id}")
async def delete_subnet(subnet_id: int, request: Request, user: User = Depends(require_operator), db: AsyncSession = Depends(get_session)):
    s = await db.get(Subnet, subnet_id)
    if not s:
        raise HTTPException(404, "Subnet not found")
    await db.delete(s)
    await db.flush()
    await reassign_subnets(db)
    await audit(db, "subnet_deleted", user, s.cidr, None, request)
    await db.commit()
    return {"ok": True}


# ---------------------------------------------------------------- addresses
SORTS = {
    "ip": cast(IPAddress.ip, INET), "hostname": IPAddress.hostname, "mac": IPAddress.mac, "vendor": IPAddress.vendor,
    "status": IPAddress.status, "last_seen": IPAddress.last_seen, "first_seen": IPAddress.first_seen,
    "device_type": IPAddress.device_type,
}


def _addr_query(q, subnet_id, status, device_type, vendor, search, tag, assignment):
    if subnet_id:
        q = q.where(IPAddress.subnet_id == subnet_id)
    if status:
        q = q.where(IPAddress.status.in_(status.split(",")))
    if device_type:
        q = q.where(IPAddress.device_type.in_(device_type.split(",")))
    if vendor:
        q = q.where(IPAddress.vendor.ilike(f"%{vendor}%"))
    if assignment:
        q = q.where(IPAddress.assignment == assignment)
    if tag:
        q = q.where(IPAddress.tags.any(tag))
    if search:
        like = f"%{search}%"
        q = q.where(or_(IPAddress.ip.ilike(like), IPAddress.hostname.ilike(like), IPAddress.mac.ilike(like),
                        IPAddress.vendor.ilike(like), IPAddress.notes.ilike(like), cast(IPAddress.tags, String).ilike(like)))
    return q


@router.get("/addresses")
async def list_addresses(
    subnet_id: int | None = None,
    status: str | None = None,
    device_type: str | None = None,
    vendor: str | None = None,
    q: str | None = Query(None, max_length=128),
    tag: str | None = None,
    assignment: str | None = None,
    sort: str = "ip",
    order: str = "asc",
    include_free: bool = False,
    pg: tuple[int, int] = Depends(page_params),
    _: User = Depends(require_viewer),
    db: AsyncSession = Depends(get_session),
):
    page, size = pg
    col = SORTS.get(sort, SORTS["ip"])
    base = _addr_query(select(IPAddress), subnet_id, status, device_type, vendor, q, tag, assignment)
    if include_free and subnet_id and not (q or device_type or vendor or tag or assignment):
        # Full address plan of one subnet, including addresses with no record (available/unknown)
        s = await db.get(Subnet, subnet_id)
        net = ipaddress.ip_network(s.cidr)
        if net.num_addresses > 4096:
            raise HTTPException(400, "Full address view is limited to subnets of 4096 addresses or fewer")
        reliable, _note = await _reliability(db, s)
        recs = {r.ip: r for r in (await db.execute(select(IPAddress).where(IPAddress.subnet_id == subnet_id))).scalars()}
        rows = []
        hosts = list(net.hosts()) if net.num_addresses > 2 else list(net)
        for a in hosts:
            r = recs.get(str(a))
            if r:
                rows.append(to_dict(r))
            else:
                rows.append({"id": None, "ip": str(a), "subnet_id": subnet_id, "status": "available" if reliable else "unknown",
                             "device_type": None, "reserved": False, "assignment": None})
        if status:
            rows = [r for r in rows if r["status"] in status.split(",")]
        if order == "desc":
            rows.reverse()
        return {"total": len(rows), "items": rows[(page - 1) * size : page * size], "available_reliable": reliable}
    total = (await db.execute(select(func.count()).select_from(base.subquery()))).scalar()
    q2 = base.order_by(col.desc().nulls_last() if order == "desc" else col.asc().nulls_last()).offset((page - 1) * size).limit(size)
    rows = (await db.execute(q2)).scalars().all()
    return {"total": total, "items": [to_dict(r) for r in rows]}


@router.get("/addresses/export.csv")
async def export_addresses(
    subnet_id: int | None = None, status: str | None = None, device_type: str | None = None, vendor: str | None = None,
    q: str | None = None, tag: str | None = None, assignment: str | None = None,
    _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session),
):
    rows = (await db.execute(_addr_query(select(IPAddress), subnet_id, status, device_type, vendor, q, tag, assignment)
                             .order_by(cast(IPAddress.ip, INET)))).scalars().all()
    subnets = {s.id: s.cidr for s in (await db.execute(select(Subnet))).scalars()}
    data = [{**to_dict(r), "subnet": subnets.get(r.subnet_id)} for r in rows]
    cols = ["ip", "subnet", "mac", "hostname", "vendor", "device_type", "vlan", "status", "assignment", "reserved",
            "reservation_note", "first_seen", "last_seen", "last_response", "discovery_sources", "tags", "notes"]
    return csv_response(data, f"nextrace-ip-inventory-{datetime.now(timezone.utc):%Y%m%d-%H%M}.csv", cols)


class AddressIn(BaseModel):
    ip: str
    hostname: str | None = Field(None, max_length=255)
    mac: str | None = None
    device_type: str = "unknown"
    vlan: int | None = Field(None, ge=1, le=4094)
    assignment: str = Field("unknown", pattern="^(dhcp|static|unknown)$")
    reserved: bool = False
    reservation_note: str | None = Field(None, max_length=255)
    notes: str | None = Field(None, max_length=4000)
    tags: list[str] | None = None


class AddressPatch(BaseModel):
    hostname: str | None = Field(None, max_length=255)
    mac: str | None = None
    device_type: str | None = None
    vlan: int | None = Field(None, ge=1, le=4094)
    assignment: str | None = Field(None, pattern="^(dhcp|static|unknown)$")
    reserved: bool | None = None
    reservation_note: str | None = Field(None, max_length=255)
    notes: str | None = Field(None, max_length=4000)
    tags: list[str] | None = None
    approved: bool | None = None
    excluded: bool | None = None


def _check_tags(tags):
    if tags and (len(tags) > 20 or any(len(t) > 32 for t in tags)):
        raise HTTPException(400, "Up to 20 tags of at most 32 characters")


@router.post("/addresses")
async def create_address(body: AddressIn, request: Request, user: User = Depends(require_operator), db: AsyncSession = Depends(get_session)):
    ip = str(parse_ip(body.ip))
    if body.device_type not in DEVICE_TYPES:
        raise HTTPException(400, "Invalid device type")
    _check_tags(body.tags)
    if (await db.execute(select(IPAddress).where(IPAddress.ip == ip))).scalar_one_or_none():
        raise HTTPException(409, f"{ip} already exists in the inventory")
    mac = normalize_mac(body.mac) if body.mac else None
    if body.mac and not mac:
        raise HTTPException(400, "Invalid MAC address")
    rec = IPAddress(**body.model_dump(exclude={"ip", "mac"}), ip=ip, mac=mac,
                    status="reserved" if body.reserved else "unknown",
                    assignment_source="manual" if body.assignment != "unknown" else None)
    if body.reserved:
        rec.reserved_by, rec.reserved_at = user.username, datetime.now(timezone.utc)
    db.add(rec)
    db.add(IPHistory(ip=ip, change="created", new_value=body.hostname or "manual record", source=user.username))
    await db.flush()
    await reassign_subnets(db)
    await audit(db, "ip_created", user, ip, None, request)
    await db.commit()
    return to_dict(rec)


@router.get("/addresses/{ip}")
async def get_address(ip: str, _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    rec = (await db.execute(select(IPAddress).where(IPAddress.ip == str(parse_ip(ip))))).scalar_one_or_none()
    if not rec:
        raise HTTPException(404, "Address not in inventory")
    hist = (await db.execute(select(IPHistory).where(IPHistory.ip == rec.ip).order_by(IPHistory.ts.desc()).limit(200))).scalars()
    conflicts = (await db.execute(select(IPConflict).where(IPConflict.ip == rec.ip).order_by(IPConflict.detected_at.desc()))).scalars()
    return {**to_dict(rec), "history": [to_dict(h) for h in hist], "conflicts": [to_dict(c) for c in conflicts]}


@router.patch("/addresses/{ip}")
async def update_address(ip: str, body: AddressPatch, request: Request, user: User = Depends(require_operator), db: AsyncSession = Depends(get_session)):
    ip = str(parse_ip(ip))
    rec = (await db.execute(select(IPAddress).where(IPAddress.ip == ip))).scalar_one_or_none()
    if not rec:
        raise HTTPException(404, "Address not in inventory")
    data = body.model_dump(exclude_unset=True)
    if "device_type" in data and data["device_type"] not in DEVICE_TYPES:
        raise HTTPException(400, "Invalid device type")
    _check_tags(data.get("tags"))
    if "mac" in data and data["mac"]:
        m = normalize_mac(data["mac"])
        if not m:
            raise HTTPException(400, "Invalid MAC address")
        data["mac"] = m
    for k, v in data.items():
        old = getattr(rec, k)
        if old != v and k in ("hostname", "mac", "reserved", "assignment", "device_type", "approved", "excluded"):
            db.add(IPHistory(ip=ip, change=k, old_value=None if old is None else str(old), new_value=None if v is None else str(v), source=user.username))
        setattr(rec, k, v)
    if "assignment" in data:
        rec.assignment_source = "manual"
    if data.get("reserved") is True:
        rec.reserved_by, rec.reserved_at = user.username, datetime.now(timezone.utc)
    if "approved" in data:
        rec.approved_by, rec.approved_at = (user.username, datetime.now(timezone.utc)) if data["approved"] else (None, None)
    await db.flush()
    await refresh_ip_statuses(db)
    await audit(db, "ip_updated", user, ip, data, request)
    await db.commit()
    await db.refresh(rec)
    return to_dict(rec)


@router.delete("/addresses/{ip}")
async def delete_address(ip: str, request: Request, user: User = Depends(require_operator), db: AsyncSession = Depends(get_session)):
    ip = str(parse_ip(ip))
    rec = (await db.execute(select(IPAddress).where(IPAddress.ip == ip))).scalar_one_or_none()
    if not rec:
        raise HTTPException(404, "Address not in inventory")
    await db.delete(rec)
    db.add(IPHistory(ip=ip, change="deleted", old_value=rec.hostname, source=user.username))
    await audit(db, "ip_deleted", user, ip, None, request)
    await db.commit()
    return {"ok": True}


@router.get("/reservations")
async def reservations(_: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    rows = (await db.execute(select(IPAddress).where(IPAddress.reserved.is_(True)).order_by(cast(IPAddress.ip, INET)))).scalars()
    return [to_dict(r) for r in rows]


@router.get("/history")
async def ip_history(ip: str | None = None, mac: str | None = None, device_id: int | None = None, change: str | None = None,
                     limit: int = Query(200, le=2000), _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    """IP history: one row per observed change. Filter by address, by MAC (follows a device across addresses)
    or by device; ``change`` accepts a comma-separated list (ip_changed, ip_released, mac_change, hostname_change, status, ...)."""
    from ..services.validation import normalize_mac

    q = select(IPHistory)
    if ip:
        q = q.where(IPHistory.ip == str(parse_ip(ip)))
    if mac:
        m = normalize_mac(mac)
        if not m:
            raise HTTPException(400, "Invalid MAC address")
        q = q.where(or_(IPHistory.mac == m, IPHistory.old_value == m, IPHistory.new_value == m))
    if device_id:
        q = q.where(IPHistory.device_id == device_id)
    if change:
        q = q.where(IPHistory.change.in_(change.split(",")))
    rows = (await db.execute(q.order_by(IPHistory.ts.desc(), IPHistory.id.desc()).limit(limit))).scalars().all()
    names = {d.id: d.name for d in (await db.execute(select(Device).where(Device.id.in_({r.device_id for r in rows if r.device_id} or {0})))).scalars()}
    return [{**to_dict(r), "device_name": names.get(r.device_id)} for r in rows]


@router.get("/mac-timeline")
async def mac_timeline(mac: str, _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    """Every address a MAC has held, with first/last time, from IP history and the neighbor table."""
    from ..models import NeighborEntry
    from ..services.validation import normalize_mac

    m = normalize_mac(mac)
    if not m:
        raise HTTPException(400, "Invalid MAC address")
    spans: dict[str, dict] = {}
    for n in (await db.execute(select(NeighborEntry).where(NeighborEntry.mac == m))).scalars():
        sp = spans.setdefault(n.ip, {"ip": n.ip, "first_seen": n.first_seen, "last_seen": n.last_seen, "sources": set()})
        sp["first_seen"], sp["last_seen"] = min(sp["first_seen"], n.first_seen), max(sp["last_seen"], n.last_seen)
        sp["sources"].add("neighbor table")
    for h in (await db.execute(select(IPHistory).where(IPHistory.mac == m).order_by(IPHistory.ts))).scalars():
        sp = spans.setdefault(h.ip, {"ip": h.ip, "first_seen": h.ts, "last_seen": h.ts, "sources": set()})
        sp["first_seen"], sp["last_seen"] = min(sp["first_seen"], h.ts), max(sp["last_seen"], h.ts)
        sp["sources"].add("discovery")
    current = (await db.execute(select(IPAddress.ip).where(IPAddress.mac == m))).scalars().all()
    out = sorted(({**v, "sources": sorted(v["sources"]), "current": v["ip"] in current} for v in spans.values()),
                 key=lambda x: x["last_seen"], reverse=True)
    return {"mac": m, "current": current, "addresses": out}


# ---------------------------------------------------------------- conflicts
@router.get("/conflicts")
async def conflicts(status: str | None = None, _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    q = select(IPConflict)
    if status:
        q = q.where(IPConflict.status == status)
    rows = (await db.execute(q.order_by(IPConflict.last_observed.desc()).limit(500))).scalars()
    from ..services import oui

    out = []
    for c in rows:
        d = to_dict(c)
        d["vendors"] = {m: oui.lookup(m) for m in c.macs}
        out.append(d)
    return out


@router.post("/conflicts/{conflict_id}/resolve")
async def resolve_conflict(conflict_id: int, request: Request, user: User = Depends(require_operator), db: AsyncSession = Depends(get_session)):
    c = await db.get(IPConflict, conflict_id)
    if not c:
        raise HTTPException(404, "Conflict not found")
    c.status = "resolved"
    c.resolved_at = datetime.now(timezone.utc)
    await resolve_alert(db, f"duplicate_ip:{c.ip}", by=user.username)
    await audit(db, "conflict_resolved", user, c.ip, None, request)
    await db.commit()
    return to_dict(c)


@router.get("/summary")
async def summary(_: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    subnets = (await db.execute(select(Subnet))).scalars().all()
    stats = [await subnet_stats(db, s) for s in subnets]
    reliable = [s for s in stats if s["available_reliable"]]
    return {
        "subnets": len(stats),
        "total_capacity": sum(s["usable_capacity"] for s in stats),
        "used": sum(s["used"] for s in stats),
        "online": sum(s["online"] for s in stats),
        "reserved": sum(s["reserved"] for s in stats),
        "available": sum(s["available"] for s in reliable) if reliable else None,
        "available_subnets_reliable": len(reliable),
        "tracked_addresses": (await db.execute(select(func.count()).select_from(IPAddress))).scalar(),
        "active_conflicts": (await db.execute(select(func.count()).select_from(IPConflict).where(IPConflict.status == "active"))).scalar(),
    }


@router.get("/subnet-suggestions")
async def subnet_suggestions(_: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    """Subnets reported by SNMP routers (IP-MIB ipAddrTable) and the monitoring host that are not in IPAM yet."""
    known = [ipaddress.ip_network(c) for c in (await db.execute(select(Subnet.cidr))).scalars()]
    out: dict[str, dict] = {}
    for d in (await db.execute(select(Device).where(Device.snmp_info.is_not(None)))).scalars():
        for a in (d.snmp_info or {}).get("ip_addresses") or []:
            n = a.get("network")
            if not n:
                continue
            net = ipaddress.ip_network(n)
            if net.prefixlen >= 31 or net.is_loopback or any(net == k for k in known):
                continue
            out.setdefault(str(net), {"cidr": str(net), "gateway": a["ip"], "source": f"SNMP ipAddrTable of {d.name}", "device_id": d.id})
    for s in await netinfo.local_subnets():
        net = ipaddress.ip_network(s["cidr"])
        if not any(net == k for k in known):
            out.setdefault(str(net), {"cidr": str(net), "gateway": None, "source": f"monitoring host interface {s['interface']}"})
    return list(out.values())
