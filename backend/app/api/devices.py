from __future__ import annotations

import ipaddress
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import String, cast, func, or_, select, text
from sqlalchemy.dialects.postgresql import INET
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import get_session
from ..models import (
    EndpointAgent,
    Device,
    DeviceHistory,
    Event,
    HeartbeatSample,
    Interface,
    IPAddress,
    IPHistory,
    Outage,
    DeviceFingerprint,
    NeighborEntry,
    PortChange,
    PortScan,
    ServiceRecord,
    SNMPMacEntry,
    SNMPMetric,
    SNMPNeighbor,
    SNMPCredential,
    SNMPVlan,
    Subnet,
    TopologyLink,
    User,
)
from ..security import audit, require_operator, require_viewer
from ..services import heartbeat as hb
from ..services.alerting import emit_event, resolve_prefix
from ..services.settings_store import get_section
from ..services.validation import is_hostname, normalize_mac, parse_ip
from .common import TimeRange, csv_response, page_params, to_dict
from .ipam import DEVICE_TYPES, reassign_subnets

router = APIRouter(prefix="/api/devices", tags=["devices"])
hb_router = APIRouter(prefix="/api/heartbeat", tags=["heartbeat"])

MONITOR_FIELDS = {
    "monitor_enabled", "monitor_method", "monitor_port", "monitor_path", "monitor_expect_status", "monitor_verify_tls",
    "monitor_interval_s", "monitor_timeout_ms", "monitor_retries", "monitor_packets", "failure_threshold",
    "recovery_threshold", "latency_threshold_ms", "loss_threshold_pct",
}


class DeviceIn(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    ip: str | None = None  # optional: unmanaged / inventory-only devices (e.g. an unmanaged switch) have no IP
    mac: str | None = None
    vendor: str | None = Field(None, max_length=128)
    model: str | None = Field(None, max_length=128)
    device_type: str = "unknown"
    interface: str | None = Field(None, max_length=64)
    vlan: int | None = Field(None, ge=1, le=4094)
    connection_type: str | None = Field(None, max_length=32)
    is_gateway: bool = False
    notes: str | None = Field(None, max_length=4000)
    tags: list[str] | None = None
    monitor_enabled: bool = True
    monitor_method: str = Field("icmp", pattern="^(icmp|tcp|http|https)$")
    monitor_port: int | None = Field(None, ge=1, le=65535)
    monitor_path: str | None = Field(None, max_length=255)
    monitor_expect_status: int | None = Field(None, ge=100, le=599)
    monitor_verify_tls: bool = True
    monitor_interval_s: int | None = Field(None, le=86400)
    monitor_timeout_ms: int = Field(1000, ge=100, le=30000)
    monitor_retries: int = Field(1, ge=0, le=5)
    monitor_packets: int = Field(3, ge=1, le=10)
    failure_threshold: int = Field(3, ge=1, le=20)
    recovery_threshold: int = Field(2, ge=1, le=20)
    latency_threshold_ms: float | None = Field(200, ge=1, le=60000)
    loss_threshold_pct: float | None = Field(20, ge=0, le=100)
    snmp_enabled: bool = False
    snmp_credential_id: int | None = None
    snmp_interval_s: int = Field(300, ge=60, le=86400)
    management_mode: str = Field("managed", pattern="^(managed|unmanaged)$")
    inventory_only: bool = False
    location: str | None = Field(None, max_length=128)
    port_count: int | None = Field(None, ge=1, le=1024)


class DevicePatch(BaseModel):
    name: str | None = Field(None, min_length=1, max_length=128)
    ip: str | None = None
    mac: str | None = None
    vendor: str | None = Field(None, max_length=128)
    model: str | None = Field(None, max_length=128)
    device_type: str | None = None
    interface: str | None = Field(None, max_length=64)
    vlan: int | None = Field(None, ge=1, le=4094)
    connection_type: str | None = Field(None, max_length=32)
    is_gateway: bool | None = None
    notes: str | None = Field(None, max_length=4000)
    tags: list[str] | None = None
    monitor_enabled: bool | None = None
    monitor_method: str | None = Field(None, pattern="^(icmp|tcp|http|https)$")
    monitor_port: int | None = Field(None, ge=1, le=65535)
    monitor_path: str | None = Field(None, max_length=255)
    monitor_expect_status: int | None = Field(None, ge=100, le=599)
    monitor_verify_tls: bool | None = None
    monitor_interval_s: int | None = Field(None, le=86400)
    monitor_timeout_ms: int | None = Field(None, ge=100, le=30000)
    monitor_retries: int | None = Field(None, ge=0, le=5)
    monitor_packets: int | None = Field(None, ge=1, le=10)
    failure_threshold: int | None = Field(None, ge=1, le=20)
    recovery_threshold: int | None = Field(None, ge=1, le=20)
    latency_threshold_ms: float | None = Field(None, ge=1, le=60000)
    loss_threshold_pct: float | None = Field(None, ge=0, le=100)
    snmp_enabled: bool | None = None
    snmp_credential_id: int | None = None
    snmp_interval_s: int | None = Field(None, ge=60, le=86400)
    excluded: bool | None = None
    type_locked: bool | None = None
    port_scan_profile: str | None = Field(None, pattern="^(common|extended)$")
    port_scan_interval_h: int | None = Field(None, ge=1, le=8760)
    management_mode: str | None = Field(None, pattern="^(managed|unmanaged)$")
    inventory_only: bool | None = None
    discovery_tracked: bool | None = None
    location: str | None = Field(None, max_length=128)
    port_count: int | None = Field(None, ge=1, le=1024)


async def _validate(db: AsyncSession, data: dict) -> dict:
    if "ip" in data and data["ip"] is not None:
        a = parse_ip(data["ip"])
        if a.is_multicast or a.is_unspecified:
            raise HTTPException(400, "Invalid device IP")
        data["ip"] = str(a)
    if data.get("mac"):
        m = normalize_mac(data["mac"])
        if not m:
            raise HTTPException(400, "Invalid MAC address")
        data["mac"] = m
    if "device_type" in data and data["device_type"] not in DEVICE_TYPES:
        raise HTTPException(400, f"device_type must be one of {DEVICE_TYPES}")
    if data.get("tags") and (len(data["tags"]) > 20 or any(len(t) > 32 for t in data["tags"])):
        raise HTTPException(400, "Up to 20 tags of at most 32 characters")
    mon = await get_section(db, "monitoring")
    if data.get("monitor_interval_s") is not None and data["monitor_interval_s"] < mon["min_heartbeat_interval_s"]:
        raise HTTPException(400, f"Monitoring interval must be at least {mon['min_heartbeat_interval_s']}s (Settings > Monitoring)")
    if data.get("monitor_method") in ("tcp",) and not data.get("monitor_port"):
        data.setdefault("monitor_port", 80)
    if data.get("monitor_path") and not data["monitor_path"].startswith("/"):
        raise HTTPException(400, "HTTP path must start with /")
    if data.get("snmp_credential_id") and not await db.get(SNMPCredential, data["snmp_credential_id"]):
        raise HTTPException(400, "SNMP credential not found")
    if "ip" in data and data["ip"] in ("",):
        data["ip"] = None
    # a check must finish well before the next one starts
    iv = data.get("monitor_interval_s")
    t = data.get("monitor_timeout_ms")
    if iv and t and (t / 1000) * (data.get("monitor_retries", 1) + 1) * max(1, data.get("monitor_packets", 1)) > iv:
        raise HTTPException(400, "Timeout x retries x packets must be shorter than the monitoring interval")
    return data


def apply_capability_rules(data: dict, current: Device | None = None) -> list[str]:
    """Normalize monitoring settings that the device cannot support. Returns human-readable adjustments.

    * no management IP          -> ICMP heartbeat, SNMP and port scans are switched off; the device is inventory-only
    * management_mode=unmanaged -> SNMP is switched off (an unmanaged switch has no SNMP agent)
    * inventory_only            -> heartbeat and SNMP off; status 'inventory_only'; never alerted on
    """
    def val(k, default=None):
        return data[k] if k in data else (getattr(current, k) if current is not None else default)

    notes: list[str] = []
    ip = val("ip")
    mode = val("management_mode", "managed")
    inv = bool(val("inventory_only", False))
    if not ip:
        if not inv:
            data["inventory_only"] = inv = True
            notes.append("No management IP: registered as inventory only")
    if mode == "unmanaged" and (val("snmp_enabled") or val("snmp_credential_id")):
        data["snmp_enabled"], data["snmp_credential_id"] = False, None
        notes.append("Unmanaged device: SNMP polling disabled")
    if inv:
        if val("monitor_enabled"):
            data["monitor_enabled"] = False
            notes.append("ICMP heartbeat disabled (inventory only" + (", no management IP)" if not ip else ")"))
        if val("snmp_enabled"):
            data["snmp_enabled"] = False
            notes.append("SNMP polling disabled (inventory only)")
        if val("port_scan_interval_h"):
            data["port_scan_interval_h"] = None
        data["discovery_tracked"] = False
    return notes


def monitoring_capability(d: Device) -> dict:
    """What NexTrace can observe about this device, for the inventory's Monitoring column."""
    if not d.ip:
        return {"code": "not_supported", "label": "Not Supported", "detail": "No management IP: nothing can be polled"}
    if d.inventory_only:
        return {"code": "not_supported" if d.management_mode == "unmanaged" else "inventory",
                "label": "Not Supported" if d.management_mode == "unmanaged" else "Inventory only",
                "detail": "Inventory record: not polled and never alerted on"}
    parts = []
    if d.monitor_enabled:
        parts.append(d.monitor_method.upper())
    if d.snmp_enabled:
        parts.append("SNMP")
    if parts:
        return {"code": "monitored", "label": " + ".join(parts), "detail": f"Heartbeat every {d.monitor_interval_s}s" if d.monitor_enabled else "SNMP only"}
    if d.discovery_tracked:
        return {"code": "discovery", "label": "Discovery", "detail": "Status from discovery scans (ARP/ICMP), with offline thresholds"}
    return {"code": "disabled", "label": "Disabled", "detail": "Monitoring switched off"}


SOURCE_LABELS = {"arp": "ARP", "arp-cache": "ARP", "icmp": "ICMP", "tcp": "TCP", "nmap": "nmap", "snmp": "SNMP", "dhcp": "DHCP",
                 "dns": "DNS", "mdns": "mDNS", "local": "Local", "lldp": "LLDP"}
WORKSTATION_TYPES = ["desktop", "laptop"]
SERVER_TYPES = ["server", "linux_server", "windows_server", "docker_host", "nas", "virtual_machine"]


def _category(q, categories: str | None, new_hours: float):
    for c in (categories or "").split(","):
        c = c.strip()
        if not c:
            continue
        if c == "online":
            q = q.where(Device.status == "online")
        elif c == "offline":
            q = q.where(Device.status == "offline")
        elif c == "new":
            q = q.where(Device.first_seen >= datetime.now(timezone.utc) - timedelta(hours=new_hours))
        elif c == "unknown":
            q = q.where(Device.device_type == "unknown")
        elif c == "routers":
            q = q.where(Device.device_type.in_(["router", "gateway", "firewall"]))
        elif c == "switches":
            q = q.where(Device.device_type.in_(["switch", "managed_switch"]))
        elif c == "servers":
            q = q.where(Device.device_type.in_(SERVER_TYPES))
        elif c == "workstations":
            q = q.where(Device.device_type.in_(WORKSTATION_TYPES))
        elif c == "printers":
            q = q.where(Device.device_type == "printer")
        elif c == "wireless":
            q = q.where(or_(Device.connection_type == "wireless", Device.device_type.in_(["access_point", "mobile"])))
        elif c == "unmanaged":
            q = q.where(Device.management_mode == "unmanaged")
        elif c == "managed":
            q = q.where(Device.management_mode == "managed", Device.inventory_only.is_(False))
        elif c == "agent":
            q = q.where(Device.id.in_(select(EndpointAgent.device_id).where(EndpointAgent.status == "active", EndpointAgent.device_id.is_not(None))))
        elif c == "inventory_only":
            q = q.where(Device.inventory_only.is_(True))
        else:
            raise HTTPException(400, f"Unknown category {c!r}")
    return q


def _filter(q, search, status, device_type, subnet_id, tag, vendor, monitored, os=None, unknown=None, new_days=None,
            unseen_days=None, excluded=None):
    if os:
        q = q.where(Device.os_family.in_(os.split(",")))
    if unknown:
        q = q.where(Device.device_type == "unknown")
    if new_days:
        q = q.where(Device.first_seen >= datetime.now(timezone.utc) - timedelta(days=new_days))
    if unseen_days:
        q = q.where(or_(Device.last_seen.is_(None), Device.last_seen < datetime.now(timezone.utc) - timedelta(days=unseen_days)))
    if excluded is not None:
        q = q.where(Device.excluded.is_(excluded))
    if status:
        q = q.where(Device.status.in_(status.split(",")))
    if device_type:
        q = q.where(Device.device_type.in_(device_type.split(",")))
    if subnet_id:
        q = q.where(Device.subnet_id == subnet_id)
    if tag:
        q = q.where(Device.tags.any(tag))
    if vendor:
        q = q.where(Device.vendor.ilike(f"%{vendor}%"))
    if monitored is not None:
        q = q.where(Device.monitor_enabled.is_(monitored))
    if search:
        like = f"%{search}%"
        q = q.where(or_(Device.name.ilike(like), Device.ip.ilike(like), Device.mac.ilike(like), Device.vendor.ilike(like),
                        Device.notes.ilike(like), cast(Device.tags, String).ilike(like)))
    return q


SORTS = {"name": Device.name, "ip": cast(Device.ip, INET), "status": Device.status, "type": Device.device_type,
         "vendor": Device.vendor, "last_seen": Device.last_seen, "latency": Device.last_latency_ms, "first_seen": Device.first_seen}


def device_out(d: Device, subnets: dict[int, str] | None = None, new_hours: float = 24) -> dict:
    out = to_dict(d)
    out["subnet"] = (subnets or {}).get(d.subnet_id)
    out["monitoring_capability"] = monitoring_capability(d)
    out["status_label"] = "Inventory Only" if d.inventory_only else (d.status or "unknown").capitalize()
    out["discovery_source"] = sorted({SOURCE_LABELS.get(x, x.upper()) for x in (d.discovery_sources or [])}) or \
        (["Manual"] if d.origin == "manual" else [])
    out["connection"] = d.connection_type or "unknown"
    first = d.first_seen
    out["is_new"] = bool(first and first >= datetime.now(timezone.utc) - timedelta(hours=new_hours))
    return out


@router.get("")
async def list_devices(
    q: str | None = Query(None, max_length=128), status: str | None = None, device_type: str | None = None,
    subnet_id: int | None = None, tag: str | None = None, vendor: str | None = None, monitored: bool | None = None,
    os: str | None = None, unknown: bool | None = None, new_days: int | None = Query(None, ge=1, le=365),
    unseen_days: int | None = Query(None, ge=1, le=3650), excluded: bool | None = None, category: str | None = Query(None, max_length=200),
    sort: str = "ip", order: str = "asc", pg: tuple[int, int] = Depends(page_params),
    _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session),
):
    page, size = pg
    dcfg = await get_section(db, "discovery")
    base = _filter(select(Device), q, status, device_type, subnet_id, tag, vendor, monitored, os, unknown, new_days, unseen_days, excluded)
    base = _category(base, category, float(dcfg.get("new_device_hours") or 24))
    total = (await db.execute(select(func.count()).select_from(base.subquery()))).scalar()
    col = SORTS.get(sort, SORTS["ip"])
    rows = (await db.execute(base.order_by(col.desc().nulls_last() if order == "desc" else col.asc().nulls_last())
                             .offset((page - 1) * size).limit(size))).scalars().all()
    subnets = {s.id: s.cidr for s in (await db.execute(select(Subnet))).scalars()}
    open_ports: dict[str, list[int]] = {}
    for ip, port in (await db.execute(select(ServiceRecord.ip, ServiceRecord.port).where(
            ServiceRecord.state == "open", ServiceRecord.ip.in_([d.ip for d in rows] or [""])).order_by(ServiceRecord.port))).all():
        open_ports.setdefault(ip, []).append(port)
    nh = float(dcfg.get("new_device_hours") or 24)
    agents = await _agent_states(db, [d.id for d in rows])
    return {"total": total, "items": [{**device_out(d, subnets, nh), "open_ports": open_ports.get(d.ip) if d.ip else None,
                                       "agent": agents.get(d.id)} for d in rows]}


async def _agent_states(db: AsyncSession, device_ids: list[int]) -> dict[int, dict]:
    """Endpoint agent status per device (online/offline/pending), for the inventory's Agent column."""
    if not device_ids:
        return {}
    off = (await get_section(db, "agents"))["offline_after_s"]
    now = datetime.now(timezone.utc)
    out: dict[int, dict] = {}
    for a in (await db.execute(select(EndpointAgent).where(EndpointAgent.device_id.in_(device_ids), EndpointAgent.status == "active"))).scalars():
        state = "pending" if not a.last_heartbeat else ("online" if (now - a.last_heartbeat).total_seconds() <= off else "offline")
        out[a.device_id] = {"id": a.id, "state": state, "version": a.agent_version, "last_heartbeat": a.last_heartbeat}
    return out


@router.get("/facets")
async def device_facets(_: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    """Values for inventory filter drop-downs."""
    async def col(c):
        return [{"value": v, "count": n} for v, n in (await db.execute(select(c, func.count()).group_by(c).order_by(func.count().desc()))).all() if v]
    dcfg = await get_section(db, "discovery")
    cats = {}
    for c in ("online", "offline", "new", "unknown", "routers", "switches", "servers", "workstations", "printers", "wireless",
              "managed", "unmanaged", "inventory_only", "agent"):
        cats[c] = (await db.execute(select(func.count()).select_from(
            _category(select(Device), c, float(dcfg.get("new_device_hours") or 24)).subquery()))).scalar()
    return {"types": await col(Device.device_type), "vendors": (await col(Device.vendor))[:100], "os": await col(Device.os_family),
            "categories": cats, "statuses": await col(Device.status), "tags": [{"value": t, "count": n} for t, n in (await db.execute(
                text("SELECT t, count(*) FROM devices, unnest(tags) t GROUP BY t ORDER BY 2 DESC LIMIT 100"))).all()]}


@router.get("/export.csv")
async def export_devices(
    q: str | None = Query(None, max_length=128), status: str | None = None, device_type: str | None = None,
    subnet_id: int | None = None, tag: str | None = None, vendor: str | None = None, monitored: bool | None = None,
    os: str | None = None, unknown: bool | None = None, new_days: int | None = Query(None, ge=1, le=365),
    unseen_days: int | None = Query(None, ge=1, le=3650), excluded: bool | None = None, category: str | None = Query(None, max_length=200),
    _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session),
):
    """CSV of the inventory; accepts the same filters as the list so an export matches what is on screen."""
    query = _filter(select(Device), q, status, device_type, subnet_id, tag, vendor, monitored, os, unknown, new_days, unseen_days, excluded)
    query = _category(query, category, float((await get_section(db, "discovery")).get("new_device_hours") or 24))
    rows = (await db.execute(query.order_by(cast(Device.ip, INET)))).scalars().all()
    subnets = {s.id: s.cidr for s in (await db.execute(select(Subnet))).scalars()}
    cols = ["uuid", "name", "status_label", "ip", "mac", "hostname", "vendor", "model", "device_type", "management_mode", "location", "type_confidence", "os_name", "os_version", "subnet",
            "interface", "vlan", "connection_type", "status", "last_latency_ms", "last_loss_pct", "monitor_enabled", "monitor_method",
            "monitor_interval_s", "excluded", "first_seen", "last_seen", "last_port_scan_at", "tags", "notes"]
    return csv_response([device_out(d, subnets) for d in rows], f"nextrace-devices-{datetime.now(timezone.utc):%Y%m%d-%H%M}.csv", cols)


@router.post("")
async def create_device(body: DeviceIn, request: Request, user: User = Depends(require_operator), db: AsyncSession = Depends(get_session)):
    data = await _validate(db, body.model_dump())
    adjustments = apply_capability_rules(data)
    await _check_unique(db, data)
    mon = await get_section(db, "monitoring")
    if data.get("monitor_interval_s") is None:
        data["monitor_interval_s"] = mon["default_heartbeat_interval_s"]
    d = Device(**data, origin="manual", identity_source="mac" if data.get("mac") else "manual")
    if d.mac:
        from ..services.identity import is_locally_administered

        d.mac_randomized = is_locally_administered(d.mac)
    if d.inventory_only:
        d.status = "inventory_only"
    elif not d.monitor_enabled:
        d.status = "disabled"
    db.add(d)
    await db.flush()
    if d.ip:
        rec = (await db.execute(select(IPAddress).where(IPAddress.ip == d.ip))).scalar_one_or_none()
        if rec is None:
            rec = IPAddress(ip=d.ip, mac=d.mac, hostname=d.name if is_hostname(d.name) else None, device_type=d.device_type, status="unknown")
            db.add(rec)
        rec.device_id = d.id
        await db.flush()
        await reassign_subnets(db)
    db.add(DeviceHistory(device_id=d.id, field="created", new_value=d.ip or "inventory only (no IP)", actor=user.username))
    if adjustments:
        db.add(DeviceHistory(device_id=d.id, field="monitoring", new_value="; ".join(adjustments)[:255], actor="capability rules"))
    await audit(db, "device_created", user, f"{d.name} ({d.ip or 'no IP'})", {"adjustments": adjustments} if adjustments else None, request)
    await db.commit()
    await db.refresh(d)
    return {**device_out(d), "adjustments": adjustments}


async def _check_unique(db: AsyncSession, data: dict, exclude_id: int | None = None) -> None:
    """One inventory record per MAC: prevents duplicate identities."""
    if data.get("mac"):
        q = select(Device).where(Device.mac == data["mac"])
        if exclude_id:
            q = q.where(Device.id != exclude_id)
        other = (await db.execute(q)).scalars().first()
        if other:
            raise HTTPException(409, f"MAC {data['mac']} already belongs to device '{other.name}' (#{other.id})")


@router.get("/{device_id}")
async def get_device(device_id: int, _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    d = await db.get(Device, device_id)
    if not d:
        raise HTTPException(404, "Device not found")
    now = datetime.now(timezone.utc)
    mon = await get_section(db, "monitoring")
    avail = {}
    for label, delta in (("24h", timedelta(days=1)), ("7d", timedelta(days=7)), ("30d", timedelta(days=30))):
        a = await hb.availability(db, d, now - delta, now, mon["gap_factor"])
        avail[label] = {"availability_pct": a["availability_pct"], "downtime_s": a["downtime_s"], "samples": a["samples"]}
    subnet = await db.get(Subnet, d.subnet_id) if d.subnet_id else None
    cred = await db.get(SNMPCredential, d.snmp_credential_id) if d.snmp_credential_id else None
    events = (await db.execute(select(Event).where(Event.device_id == d.id).order_by(Event.ts.desc()).limit(50))).scalars()
    hist = (await db.execute(select(DeviceHistory).where(DeviceHistory.device_id == d.id).order_by(DeviceHistory.ts.desc()).limit(200))).scalars()
    conds = [IPHistory.device_id == d.id]
    if d.ip:
        conds.append(IPHistory.ip == d.ip)
    if d.mac:
        conds.append(IPHistory.mac == d.mac)
    ip_hist = (await db.execute(select(IPHistory).where(or_(*conds)).order_by(IPHistory.ts.desc()).limit(200))).scalars()
    from ..models import DeviceLink

    links = (await db.execute(select(DeviceLink).where(or_(DeviceLink.parent_id == d.id, DeviceLink.child_id == d.id)))).scalars().all()
    peer_ids = {l.parent_id if l.child_id == d.id else l.child_id for l in links}
    peers = {p.id: p for p in (await db.execute(select(Device).where(Device.id.in_(peer_ids or [0])))).scalars()}
    outages = (await db.execute(select(Outage).where(Outage.device_id == d.id).order_by(Outage.started_at.desc()).limit(50))).scalars()
    ifaces = (await db.execute(select(Interface).where(Interface.device_id == d.id).order_by(Interface.if_index))).scalars()
    return {
        **device_out(d, {subnet.id: subnet.cidr} if subnet else {}),
        "availability": avail,
        "total_downtime_s": await hb.total_downtime(db, d.id),
        "snmp_credential": {"id": cred.id, "name": cred.name, "version": cred.version} if cred else None,
        "events": [to_dict(e) for e in events],
        "history": [to_dict(h) for h in hist],
        "ip_history": [to_dict(h) for h in ip_hist],
        "outages": [{**to_dict(o), "duration_s": ((o.ended_at or now) - o.started_at).total_seconds()} for o in outages],
        "interfaces": [to_dict(i, {"last_counters"}) for i in ifaces],
        "manual_links": [{**to_dict(l), "role": "child" if l.child_id == d.id else "parent",
                          "peer_id": l.parent_id if l.child_id == d.id else l.child_id,
                          "peer_name": getattr(peers.get(l.parent_id if l.child_id == d.id else l.child_id), "name", None),
                          "peer_ip": getattr(peers.get(l.parent_id if l.child_id == d.id else l.child_id), "ip", None)} for l in links],
    }


@router.patch("/{device_id}")
async def update_device(device_id: int, body: DevicePatch, request: Request, user: User = Depends(require_operator), db: AsyncSession = Depends(get_session)):
    d = await db.get(Device, device_id)
    if not d:
        raise HTTPException(404, "Device not found")
    data = body.model_dump(exclude_unset=True)
    merged = await _validate(db, {c: getattr(d, c) for c in MONITOR_FIELDS} | data)
    data = {k: merged[k] for k in data}
    adjustments = apply_capability_rules(data, d)
    await _check_unique(db, data, d.id)
    if "ip" in data and data["ip"] and data["ip"] != d.ip and "inventory_only" not in body.model_fields_set and d.inventory_only \
            and d.management_mode == "managed" and not d.ip:
        data["inventory_only"] = False  # an IP was added to a device that only lacked one
    if "device_type" in data and data["device_type"] != d.device_type and "type_locked" not in data:
        data["type_locked"] = True  # a manual classification is never overwritten by fingerprinting
    if data.get("device_type") is not None and data.get("type_locked"):
        d.type_source, d.type_confidence = f"set manually by {user.username}", 100
    changed_monitoring = {}
    for k, v in data.items():
        old = getattr(d, k)
        if old == v:
            continue
        if k in MONITOR_FIELDS:
            changed_monitoring[k] = {"old": old, "new": v}
        db.add(DeviceHistory(device_id=d.id, field="monitoring" if k in MONITOR_FIELDS else k,
                             old_value=f"{k}={old}" if k in MONITOR_FIELDS else (None if old is None else str(old)),
                             new_value=f"{k}={v}" if k in MONITOR_FIELDS else (None if v is None else str(v)), actor=user.username))
        if k == "ip":
            db.add(IPHistory(ip=v, change="assigned", old_value=old, new_value=d.name, source=user.username))
        setattr(d, k, v)
    if d.inventory_only:
        if d.status != "inventory_only":
            d.status = "inventory_only"
            await resolve_prefix(db, f"device_offline:{d.id}", set(), by=user.username)
            for o in (await db.execute(select(Outage).where(Outage.device_id == d.id, Outage.ended_at.is_(None)))).scalars():
                o.ended_at = datetime.now(timezone.utc)
                o.cause = (o.cause or "") + " [closed: device set to inventory only]"
    elif d.status == "inventory_only":
        d.status = "unknown"
        d.next_check = None
    if "monitor_enabled" in data and not d.inventory_only:
        if not data["monitor_enabled"]:
            if d.discovery_tracked:
                rec = (await db.execute(select(IPAddress).where(IPAddress.ip == d.ip))).scalar_one_or_none() if d.ip else None
                d.status = rec.status if rec and rec.status in ("online", "offline") else "unknown"
            else:
                d.status = "disabled"
            await resolve_prefix(db, f"device_offline:{d.id}", set(), by=user.username)
            # close an open outage: monitoring was disabled, we no longer know the state
            for o in (await db.execute(select(Outage).where(Outage.device_id == d.id, Outage.ended_at.is_(None)))).scalars():
                o.ended_at = datetime.now(timezone.utc)
                o.cause = (o.cause or "") + " [closed: monitoring disabled]"
        elif d.status == "disabled":
            d.status = "unknown"
            d.consecutive_failures = d.consecutive_successes = 0
            d.next_check = None
    if changed_monitoring:
        d.next_check = None
        await emit_event(db, "monitoring_config_changed", f"Monitoring configuration of {d.name} changed by {user.username}",
                         device_id=d.id, details={k: {"old": str(v["old"]), "new": str(v["new"])} for k, v in changed_monitoring.items()})
    if "excluded" in data and d.ip:
        rec = (await db.execute(select(IPAddress).where(IPAddress.ip == d.ip))).scalar_one_or_none()
        if rec:
            rec.excluded = data["excluded"]
    if "ip" in data:
        await db.flush()
        await reassign_subnets(db)
    if "mac" in data:
        d.identity_source = "mac" if d.mac else (d.identity_source if d.identity_source != "mac" else "manual")
    await audit(db, "device_updated", user, f"{d.name} ({d.ip or 'no IP'})", {k: str(v) for k, v in data.items()}, request)
    await db.commit()
    await db.refresh(d)
    return {**device_out(d), "adjustments": adjustments}


@router.delete("/{device_id}")
async def delete_device(device_id: int, request: Request, confirm: bool = False, user: User = Depends(require_operator), db: AsyncSession = Depends(get_session)):
    if not confirm:
        raise HTTPException(400, "Deletion must be confirmed (confirm=true)")
    d = await db.get(Device, device_id)
    if not d:
        raise HTTPException(404, "Device not found")
    for prefix in (f"device_offline:{d.id}", f"latency:{d.id}", f"loss:{d.id}", f"gateway:{d.id}", f"switch:{d.id}"):
        await resolve_prefix(db, prefix, set(), by=user.username)
    await db.delete(d)
    await audit(db, "device_deleted", user, f"{d.name} ({d.ip})", None, request)
    await emit_event(db, "device_deleted", f"Device {d.name} ({d.ip}) deleted by {user.username}")
    await db.commit()
    return {"ok": True}


@router.post("/{device_id}/check-now")
async def check_now(device_id: int, user: User = Depends(require_operator), db: AsyncSession = Depends(get_session)):
    d = await db.get(Device, device_id)
    if not d:
        raise HTTPException(404, "Device not found")
    if d.inventory_only or not d.ip:
        raise HTTPException(400, "Inventory-only device: monitoring is not supported")
    if not d.monitor_enabled:
        raise HTTPException(400, "Monitoring is disabled for this device")
    d.next_check = datetime.now(timezone.utc)
    await db.commit()
    return {"ok": True}


@router.get("/{device_id}/heartbeat")
async def device_heartbeat(device_id: int, tr: TimeRange = Depends(), _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    d = await db.get(Device, device_id)
    if not d:
        raise HTTPException(404, "Device not found")
    mon = await get_section(db, "monitoring")
    s = await hb.series(db, d, tr.start, tr.end)
    a = await hb.availability(db, d, tr.start, tr.end, mon["gap_factor"])
    gaps = await hb.find_gaps(db, d, tr.start, tr.end, mon["gap_factor"])
    outages = (
        await db.execute(
            select(Outage).where(Outage.device_id == d.id, Outage.started_at < tr.end,
                                 (Outage.ended_at.is_(None)) | (Outage.ended_at > tr.start)).order_by(Outage.started_at)
        )
    ).scalars().all()
    now = datetime.now(timezone.utc)
    return {
        "device": {"id": d.id, "name": d.name, "ip": d.ip, "status": d.status, "method": d.monitor_method,
                   "interval_s": d.monitor_interval_s, "latency_threshold_ms": d.latency_threshold_ms,
                   "loss_threshold_pct": d.loss_threshold_pct, "monitoring_since": d.monitoring_since},
        "start": tr.start, "end": tr.end,
        **s,
        "stats": a,
        "gaps": gaps,
        "outages": [{"id": o.id, "start": o.started_at, "confirmed_at": o.confirmed_at, "end": o.ended_at,
                     "duration_s": ((o.ended_at or now) - o.started_at).total_seconds(), "cause": o.cause} for o in outages],
    }


@router.get("/{device_id}/outages")
async def device_outages(device_id: int, limit: int = Query(200, le=2000), _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    now = datetime.now(timezone.utc)
    rows = (await db.execute(select(Outage).where(Outage.device_id == device_id).order_by(Outage.started_at.desc()).limit(limit))).scalars()
    return [{**to_dict(o), "duration_s": ((o.ended_at or now) - o.started_at).total_seconds()} for o in rows]


# ---------------------------------------------------------------- heartbeat overview
@hb_router.get("/overview")
async def heartbeat_overview(tr: TimeRange = Depends(), _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    devices = (await db.execute(select(Device).order_by(cast(Device.ip, INET)))).scalars().all()
    stats = {
        r[0]: r[1:]
        for r in (
            await db.execute(
                select(HeartbeatSample.device_id,
                       func.count().filter(HeartbeatSample.result == "up"),
                       func.count().filter(HeartbeatSample.result == "down"),
                       func.count().filter(HeartbeatSample.result == "error"),
                       func.min(HeartbeatSample.min_ms), func.avg(HeartbeatSample.latency_ms), func.max(HeartbeatSample.max_ms),
                       func.avg(HeartbeatSample.loss_pct))
                .where(HeartbeatSample.ts.between(tr.start, tr.end))
                .group_by(HeartbeatSample.device_id)
            )
        ).all()
    }
    now = datetime.now(timezone.utc)
    down = {}
    for o in (await db.execute(select(Outage).where(Outage.started_at < tr.end, (Outage.ended_at.is_(None)) | (Outage.ended_at > tr.start)))).scalars():
        s, e = max(o.started_at, tr.start), min(o.ended_at or now, tr.end)
        down[o.device_id] = down.get(o.device_id, 0) + max(0, (e - s).total_seconds())
    last_out = {
        r[0]: (r[1], r[2])
        for r in (await db.execute(text(
            "SELECT DISTINCT ON (device_id) device_id, started_at, ended_at FROM outages ORDER BY device_id, started_at DESC"
        ))).all()
    }
    total_down = {r[0]: r[1] for r in (await db.execute(text(
        "SELECT device_id, sum(extract(epoch FROM coalesce(ended_at, now()) - started_at)) FROM outages GROUP BY device_id"
    ))).all()}
    out = []
    for d in devices:
        st = stats.get(d.id)
        up, dn, er = (st[0], st[1], st[2]) if st else (0, 0, 0)
        lo = last_out.get(d.id)
        out.append({
            "id": d.id, "name": d.name, "ip": d.ip, "device_type": d.device_type, "status": d.status,
            "monitor_enabled": d.monitor_enabled, "method": d.monitor_method, "interval_s": d.monitor_interval_s,
            "last_latency_ms": d.last_latency_ms, "last_loss_pct": d.last_loss_pct,
            "min_ms": st[3] if st else None, "avg_ms": round(st[4], 2) if st and st[4] is not None else None,
            "max_ms": st[5] if st else None, "avg_loss_pct": round(st[6], 2) if st and st[6] is not None else None,
            "samples_up": up, "samples_down": dn, "samples_error": er,
            "availability_pct": round(100 * up / (up + dn), 3) if up + dn else None,
            "downtime_s": round(down.get(d.id, 0), 1),
            "total_downtime_s": round(float(total_down.get(d.id) or 0), 1),
            "last_success": d.last_success, "last_failure": d.last_failure, "last_check": d.last_check,
            "monitoring_since": d.monitoring_since, "last_error": d.last_error,
            "last_downtime": {"start": lo[0], "end": lo[1]} if lo else None,
        })
    return {"start": tr.start, "end": tr.end, "devices": out}


_ = ipaddress


@router.get("/{device_id}/intel")
async def device_intel(device_id: int, _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    """Everything NexTrace knows about a device beyond heartbeat: fingerprint, services, port history,
    neighbors, switch-port location, topology links, DNS, SNMP resources and VLANs."""
    import asyncio

    from ..services import diagnostics, netinfo, oui
    from ..services.portscan import RISKY_SERVICES

    d = await db.get(Device, device_id)
    if not d:
        raise HTTPException(404, "Device not found")
    fp = (await db.execute(select(DeviceFingerprint).where(DeviceFingerprint.ip == d.ip))).scalar_one_or_none()
    services = (await db.execute(select(ServiceRecord).where(ServiceRecord.ip == d.ip).order_by(ServiceRecord.port))).scalars().all()
    changes = (await db.execute(select(PortChange).where(PortChange.ip == d.ip).order_by(PortChange.ts.desc()).limit(200))).scalars().all()
    scans = (await db.execute(select(PortScan).where(PortScan.target == d.ip).order_by(PortScan.id.desc()).limit(50))).scalars().all()
    neigh_q = select(NeighborEntry).where(NeighborEntry.ip == d.ip)
    if d.mac:
        neigh_q = select(NeighborEntry).where(or_(NeighborEntry.ip == d.ip, NeighborEntry.mac == d.mac))
    neighbors = (await db.execute(neigh_q.order_by(NeighborEntry.last_seen.desc()).limit(100))).scalars().all()
    location = []
    if d.mac:
        rows = (await db.execute(select(SNMPMacEntry, Device.name).join(Device, Device.id == SNMPMacEntry.device_id)
                                 .where(SNMPMacEntry.mac == d.mac))).all()
        counts = {}
        if rows:
            counts = {(r[0], r[1]): r[2] for r in (await db.execute(
                select(SNMPMacEntry.device_id, SNMPMacEntry.if_name, func.count()).where(
                    SNMPMacEntry.device_id.in_({m.device_id for m, _ in rows})).group_by(SNMPMacEntry.device_id, SNMPMacEntry.if_name))).all()}
        for m, swname in rows:
            n = counts.get((m.device_id, m.if_name), 0)
            location.append({"switch_id": m.device_id, "switch": swname, "port": m.if_name or m.bridge_port, "vlan": m.vlan,
                             "macs_on_port": n, "direct": n == 1, "seen_at": m.seen_at})
    node = f"dev:{d.id}"
    links = (await db.execute(select(TopologyLink).where(or_(TopologyLink.a_node == node, TopologyLink.b_node == node)))).scalars().all()
    other_ids = [int(x.split(":")[1]) for l in links for x in (l.a_node, l.b_node) if x.startswith("dev:") and x != node]
    other_names = {o.id: o.name for o in (await db.execute(select(Device).where(Device.id.in_(other_ids or [0])))).scalars()}
    subnet = await db.get(Subnet, d.subnet_id) if d.subnet_id else None
    rdns, fwd = await asyncio.gather(diagnostics.reverse_lookup(d.ip, 2.0) if d.ip else asyncio.sleep(0),
                                     diagnostics.dns_lookup(d.hostname, "A", None, 2.0) if d.hostname else asyncio.sleep(0))
    pn = await netinfo.primary_network()
    metrics = (await db.execute(select(SNMPMetric).where(SNMPMetric.device_id == d.id).order_by(SNMPMetric.ts.desc()).limit(1))).scalar_one_or_none()
    vlans = (await db.execute(select(SNMPVlan).where(SNMPVlan.device_id == d.id).order_by(SNMPVlan.vlan_id))).scalars().all()
    lldp = (await db.execute(select(SNMPNeighbor).where(SNMPNeighbor.device_id == d.id))).scalars().all()
    ip_hist = (await db.execute(select(IPHistory).where(or_(IPHistory.ip == d.ip, IPHistory.new_value == d.name))
                                .order_by(IPHistory.ts.desc()).limit(200))).scalars().all()
    flow_bytes = (await db.execute(text("SELECT coalesce(sum(bytes),0) FROM flow_minutes WHERE (src_ip = :ip OR dst_ip = :ip) AND ts > now() - interval '24 hours'"),
                                   {"ip": d.ip})).scalar()
    has_ifaces = (await db.execute(select(func.count()).select_from(Interface).where(Interface.device_id == d.id))).scalar()
    is_local = bool(d.ip) and d.ip == pn.get("ip")
    return {
        "fingerprint": to_dict(fp) if fp else None,
        "services": [{**to_dict(s), "risky": RISKY_SERVICES.get(s.port)} for s in services],
        "port_changes": [to_dict(c) for c in changes],
        "scans": [to_dict(s) for s in scans],
        "neighbors": [to_dict(n) for n in neighbors],
        "switch_location": location,
        "topology_links": [{**to_dict(l), "peer": (l.b_node if l.a_node == node else l.a_node),
                            "peer_name": other_names.get(int((l.b_node if l.a_node == node else l.a_node).split(":")[1]))
                            if (l.b_node if l.a_node == node else l.a_node).startswith("dev:") else
                            (l.b_node if l.a_node == node else l.a_node).split(":", 1)[-1],
                            "local_port": l.a_port if l.a_node == node else l.b_port,
                            "peer_port": l.b_port if l.a_node == node else l.a_port} for l in links],
        "dns": {"reverse": rdns if isinstance(rdns, str) else None, "hostname": d.hostname, "forward": fwd if isinstance(fwd, dict) else None,
                "forward_matches": bool(isinstance(fwd, dict) and any(r["value"] == d.ip for r in fwd.get("records", [])))},
        "network": {"subnet": subnet.cidr if subnet else None, "subnet_name": subnet.name if subnet else None,
                    "gateway": (subnet.gateway if subnet and subnet.gateway else pn.get("gateway")), "vlan": d.vlan or (subnet.vlan if subnet else None),
                    "dns_servers": (subnet.dns_servers if subnet and subnet.dns_servers else pn.get("dns_servers")),
                    "vendor": d.vendor or oui.lookup(d.mac), "is_monitoring_host": is_local},
        "snmp": {"resources": to_dict(metrics) if metrics else None, "vlans": [to_dict(v) for v in vlans],
                 "neighbors": [to_dict(n) for n in lldp], "port_vlans": (d.snmp_info or {}).get("port_vlans"),
                 "ip_addresses": (d.snmp_info or {}).get("ip_addresses")},
        "ip_history": [to_dict(h) for h in ip_hist],
        "traffic_sources": {"interfaces": has_ifaces, "flow_bytes_24h": int(flow_bytes or 0), "is_monitoring_host": is_local},
    }


@router.get("/{device_id}/snmp-metrics")
async def device_snmp_metrics(device_id: int, tr: TimeRange = Depends(), _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    rows = (await db.execute(select(SNMPMetric).where(SNMPMetric.device_id == device_id, SNMPMetric.ts >= tr.start, SNMPMetric.ts <= tr.end)
                             .order_by(SNMPMetric.ts).limit(20000))).scalars()
    return [to_dict(r) for r in rows]
