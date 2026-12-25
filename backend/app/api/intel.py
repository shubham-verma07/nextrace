"""Network intelligence APIs: port scans & services, topology, security & exposure,
ARP/neighbor intelligence, DNS intelligence, Wi-Fi and flow (NetFlow/sFlow/IPFIX) data.

Long-running work (port scans, topology rebuilds of large networks, flow collection)
runs in the worker; these endpoints only queue jobs and read results."""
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
    Alert,
    Device,
    DeviceFingerprint,
    DiagnosticRun,
    DNSCheck,
    DNSServer,
    Event,
    FlowExporter,
    FlowMinute,
    IPAddress,
    IPConflict,
    NeighborEntry,
    NeighborSnapshot,
    PortChange,
    PortResult,
    PortScan,
    ServiceRecord,
    Setting,
    Subnet,
    TopologyLink,
    User,
)
from ..security import audit, limiter, require_admin, require_operator, require_viewer
from ..services import dnsmon, netinfo, oui, portscan, topology, wifi
from ..services.settings_store import get_section
from ..services.validation import parse_ip
from .common import TimeRange, csv_response, page_params, to_dict

scans_router = APIRouter(prefix="/api/portscans", tags=["port scanner"])
services_router = APIRouter(prefix="/api/services", tags=["port scanner"])
topology_router = APIRouter(prefix="/api/topology", tags=["topology"])
security_router = APIRouter(prefix="/api/security", tags=["security"])
neighbors_router = APIRouter(prefix="/api/neighbors", tags=["neighbors"])
dns_router = APIRouter(prefix="/api/dns", tags=["dns"])
wifi_router = APIRouter(prefix="/api/wifi", tags=["wifi"])
flows_router = APIRouter(prefix="/api/flows", tags=["flows"])

SECURITY_EVENT_TYPES = [
    "device_discovered", "device_disappeared", "mac_changed", "neighbor_mac_changed", "ip_changed", "ip_conflict", "port_opened",
    "port_closed", "service_changed", "neighbor_new", "snmp_unavailable", "dns_failure",
]
SECURITY_ALERT_TYPES = ["new_device", "unknown_device", "duplicate_ip", "mac_changed", "ip_changed", "new_port", "port_closed",
                        "unexpected_service", "device_disappeared", "new_neighbor", "ssl_expiry"]


# =========================================================================== port scans
class ScanIn(BaseModel):
    target: str = Field(max_length=64)
    profile: str = Field("common", pattern="^(common|extended|full|custom)$")
    ports: str | None = Field(None, max_length=2000)
    service_detection: bool = True
    os_detection: bool = False


@scans_router.get("/profiles")
async def profiles(_: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    cfg = await get_section(db, "portscan")
    return {
        "profiles": [
            {"id": "common", "name": "Common ports", "ports": len(portscan.COMMON_PORTS), "list": portscan.COMMON_PORTS},
            {"id": "extended", "name": "Extended (well-known services)", "ports": len(portscan.EXTENDED_PORTS)},
            {"id": "full", "name": "All TCP ports (1-65535)", "ports": 65535, "allowed": cfg["max_ports"] >= 65535},
            {"id": "custom", "name": "Custom ports and ranges", "ports": None},
        ],
        "limits": {k: cfg[k] for k in ("max_ports", "concurrency", "rate_per_s", "timeout_ms", "allow_public", "allow_unlisted_private",
                                       "os_detection_allowed", "nmap_service_detection")},
    }


@scans_router.post("")
async def create_scan(body: ScanIn, request: Request, user: User = Depends(require_operator), db: AsyncSession = Depends(get_session)):
    limiter.check(f"portscan:{user.id}", 20, 3600)
    ip = str(parse_ip(body.target))
    try:
        scan = await portscan.create_scan(db, ip, body.profile, body.ports, body.service_detection, user.username, body.os_detection)
    except portscan.ScopeError as e:
        raise HTTPException(403, str(e))
    except ValueError as e:
        raise HTTPException(400, str(e))
    await audit(db, "port_scan", user, ip, {"profile": body.profile, "ports": (body.ports or "")[:200], "os": body.os_detection}, request)
    await db.commit()
    return to_dict(scan)


@scans_router.get("")
async def list_scans(target: str | None = None, device_id: int | None = None, status: str | None = None,
                     pg: tuple[int, int] = Depends(page_params), _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    page, size = pg
    q = select(PortScan)
    if target:
        q = q.where(PortScan.target == target)
    if device_id:
        q = q.where(PortScan.device_id == device_id)
    if status:
        q = q.where(PortScan.status.in_(status.split(",")))
    total = (await db.execute(select(func.count()).select_from(q.subquery()))).scalar()
    rows = (await db.execute(q.order_by(PortScan.id.desc()).offset((page - 1) * size).limit(size))).scalars().all()
    names = {d.id: d.name for d in (await db.execute(select(Device).where(Device.id.in_([r.device_id for r in rows if r.device_id] or [0])))).scalars()}
    return {"total": total, "items": [{**to_dict(r), "device_name": names.get(r.device_id)} for r in rows]}


@scans_router.get("/{scan_id}")
async def get_scan(scan_id: int, _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    s = await db.get(PortScan, scan_id)
    if not s:
        raise HTTPException(404, "Scan not found")
    results = (await db.execute(select(PortResult).where(PortResult.scan_id == scan_id).order_by(PortResult.port))).scalars().all()
    changes = (await db.execute(select(PortChange).where(PortChange.scan_id == scan_id).order_by(PortChange.port))).scalars().all()
    return {**to_dict(s), "results": [{**to_dict(r), "risky": portscan.RISKY_SERVICES.get(r.port)} for r in results],
            "changes": [to_dict(c) for c in changes]}


@scans_router.post("/{scan_id}/cancel")
async def cancel_scan(scan_id: int, request: Request, user: User = Depends(require_operator), db: AsyncSession = Depends(get_session)):
    s = await db.get(PortScan, scan_id)
    if not s:
        raise HTTPException(404, "Scan not found")
    if s.status in ("queued", "running"):
        s.cancel_requested = True
        if s.status == "queued":
            s.status, s.finished_at = "cancelled", datetime.now(timezone.utc)
        await audit(db, "port_scan_cancel", user, s.target, None, request)
        await db.commit()
    return to_dict(s)


# =========================================================================== services
@services_router.get("")
async def list_services(ip: str | None = None, device_id: int | None = None, state: str | None = "open", risky: bool = False,
                        baseline: bool | None = None, q: str | None = Query(None, max_length=64),
                        pg: tuple[int, int] = Depends(page_params), _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    page, size = pg
    query = select(ServiceRecord)
    if ip:
        query = query.where(ServiceRecord.ip == ip)
    if device_id:
        query = query.where(ServiceRecord.device_id == device_id)
    if state:
        query = query.where(ServiceRecord.state.in_(state.split(",")))
    if risky:
        query = query.where(ServiceRecord.port.in_(list(portscan.RISKY_SERVICES)))
    if baseline is not None:
        query = query.where(ServiceRecord.baseline.is_(baseline))
    if q:
        like = f"%{q}%"
        query = query.where(or_(ServiceRecord.ip.ilike(like), ServiceRecord.service.ilike(like), ServiceRecord.product.ilike(like),
                                cast(ServiceRecord.port, String) == q))
    total = (await db.execute(select(func.count()).select_from(query.subquery()))).scalar()
    rows = (await db.execute(query.order_by(cast(ServiceRecord.ip, INET), ServiceRecord.port).offset((page - 1) * size).limit(size))).scalars().all()
    names = {d.ip: (d.id, d.name) for d in (await db.execute(select(Device).where(Device.ip.in_([r.ip for r in rows] or [""])))).scalars()}
    return {"total": total, "items": [{**to_dict(r), "risky": portscan.RISKY_SERVICES.get(r.port),
                                       "device_name": names.get(r.ip, (None, None))[1], "device_id": names.get(r.ip, (r.device_id, None))[0]}
                                      for r in rows]}


class BaselineIn(BaseModel):
    ip: str
    ports: list[int] | None = None  # None = accept every currently open port and drop the rest from the baseline


@services_router.post("/baseline")
async def accept_baseline(body: BaselineIn, request: Request, user: User = Depends(require_operator), db: AsyncSession = Depends(get_session)):
    ip = str(parse_ip(body.ip))
    rows = (await db.execute(select(ServiceRecord).where(ServiceRecord.ip == ip))).scalars().all()
    for r in rows:
        if body.ports is None:
            r.baseline = r.state == "open"
        elif r.port in body.ports:
            r.baseline = True
    await audit(db, "service_baseline", user, ip, {"ports": body.ports}, request)
    from ..services.alerting import resolve_prefix

    if body.ports is None:
        await resolve_prefix(db, f"new_port:{ip}:", set(), by=user.username)
    else:
        for p in body.ports:
            from ..services.alerting import resolve_alert

            await resolve_alert(db, f"new_port:{ip}:{p}", by=user.username, note="added to baseline")
    await db.commit()
    return {"ok": True, "baseline": sorted(r.port for r in rows if r.baseline)}


@services_router.get("/changes")
async def port_changes(ip: str | None = None, device_id: int | None = None, tr: TimeRange = Depends(), limit: int = Query(500, le=5000),
                       _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    q = select(PortChange).where(PortChange.ts >= tr.start, PortChange.ts <= tr.end)
    if ip:
        q = q.where(PortChange.ip == ip)
    if device_id:
        q = q.where(PortChange.device_id == device_id)
    return [to_dict(c) for c in (await db.execute(q.order_by(PortChange.ts.desc()).limit(limit))).scalars()]


@services_router.get("/export.csv")
async def export_services(_: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    rows = (await db.execute(select(ServiceRecord).order_by(cast(ServiceRecord.ip, INET), ServiceRecord.port))).scalars().all()
    data = [{**to_dict(r), "tls_expires": (r.tls or {}).get("not_after"), "http_title": (r.tls or {}).get("http_title")} for r in rows]
    cols = ["ip", "protocol", "port", "state", "service", "product", "version", "baseline", "banner", "tls_expires", "http_title",
            "first_seen", "last_seen", "last_change"]
    return csv_response(data, f"nextrace-services-{datetime.now(timezone.utc):%Y%m%d-%H%M}.csv", cols)


# =========================================================================== topology
def _node_label(n: str) -> str:
    return n.split(":", 1)[1] if ":" in n else n


@topology_router.get("")
async def get_topology(include_unmanaged: bool = True, _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    links = (await db.execute(select(TopologyLink))).scalars().all()
    devices = (await db.execute(select(Device))).scalars().all()
    subnets = (await db.execute(select(Subnet))).scalars().all()
    nets = sorted([(ipaddress.ip_network(s.cidr), s) for s in subnets], key=lambda x: -x[0].prefixlen)

    def subnet_of(ip: str):
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return None
        return next((s for n, s in nets if a in n), None)

    pn = await netinfo.primary_network()
    local_ips = {a["address"] for i in await netinfo.list_interfaces() for a in i["ipv4"] + i["ipv6"]}
    nodes: dict[str, dict] = {}
    for d in devices:
        s = subnet_of(d.ip)
        s = s or (next((x for x in subnets if x.id == d.subnet_id), None) if d.subnet_id else None)
        nodes[f"dev:{d.id}"] = {
            "id": f"dev:{d.id}", "kind": "device", "device_id": d.id, "name": d.name, "ip": d.ip, "mac": d.mac,
            "type": d.device_type, "status": d.status, "latency_ms": d.last_latency_ms, "vendor": d.vendor,
            "os": d.os_name, "subnet": s.cidr if s else None, "vlan": d.vlan or (s.vlan if s else None),
            "is_gateway": d.is_gateway or bool(d.ip and d.ip == pn.get("gateway")), "is_local": bool(d.ip and d.ip in local_ips),
            "type_confidence": d.type_confidence, "snmp": d.snmp_enabled, "model": d.model,
            "management_mode": d.management_mode, "inventory_only": d.inventory_only, "location": d.location,
            "port_count": d.port_count, "last_seen": d.last_seen, "connection_type": d.connection_type,
        }
    referenced = {n for l in links for n in (l.a_node, l.b_node)}
    if include_unmanaged:
        recs = (await db.execute(select(IPAddress).where(IPAddress.status == "online", IPAddress.device_id.is_(None),
                                                         IPAddress.ip.notin_(list(local_ips) or [""])))).scalars().all()
        fps = {f.ip: f for f in (await db.execute(select(DeviceFingerprint).where(DeviceFingerprint.ip.in_([r.ip for r in recs] or [""])))).scalars()}
        for r in recs:
            s = subnet_of(r.ip)
            f = fps.get(r.ip)
            nodes[f"ip:{r.ip}"] = {
                "id": f"ip:{r.ip}", "kind": "address", "name": r.hostname or r.ip, "ip": r.ip, "mac": r.mac,
                "type": r.device_type, "status": "online", "latency_ms": r.response_ms, "vendor": r.vendor,
                "os": f.os_name if f else None, "subnet": s.cidr if s else None, "vlan": r.vlan or (s.vlan if s else None),
                "is_gateway": r.ip == pn.get("gateway"), "is_local": r.ip == pn.get("ip"), "type_confidence": r.type_confidence,
            }
    if "host" not in nodes and not any(n.get("is_local") for n in nodes.values()):
        nodes["host"] = {"id": "host", "kind": "host", "name": pn.get("hostname") or "NexTrace host", "ip": pn.get("ip"),
                         "type": "server", "status": "online", "is_local": True, "subnet": pn.get("subnet"),
                         "addresses": sorted(ip for ip in local_ips if not ip.startswith(("127.", "::1", "fe80"))),
                         "note": "The NexTrace monitoring host"}
    for n in referenced:
        if n.startswith("ext:") and n not in nodes:
            nodes[n] = {"id": n, "kind": "external", "name": _node_label(n), "type": "unknown", "status": "unknown",
                        "note": "Reported by an LLDP/CDP neighbor table; not in the NexTrace inventory"}
    out_links = []
    for l in links:
        if l.a_node in nodes and l.b_node in nodes:
            ev = l.evidence or {}
            src, dst = (ev["parent"], ev["child"]) if l.kind == "manual" and ev.get("parent") else (l.a_node, l.b_node)
            out_links.append({**to_dict(l), "source": src, "target": dst})
    # Internet: the gateway's upstream. Drawn inferred: NexTrace sees the default route, not the WAN link itself.
    gw_node = next((n["id"] for n in nodes.values() if n.get("is_gateway") and n["kind"] != "host"), None)
    if gw_node:
        nodes["internet"] = {"id": "internet", "kind": "internet", "name": "Internet", "type": "internet", "status": "unknown",
                             "note": "Upstream of the default gateway. NexTrace does not monitor the WAN link itself."}
        out_links.append({"id": "wan", "source": "internet", "target": gw_node, "a_node": "internet", "b_node": gw_node,
                          "kind": "wan", "confidence": "inferred", "evidence": {"source": "default route of the monitoring host"},
                          "first_seen": None, "last_seen": None})
    groups = {"subnets": sorted({n["subnet"] for n in nodes.values() if n.get("subnet")}),
              "vlans": sorted({n["vlan"] for n in nodes.values() if n.get("vlan")})}
    built = (await db.execute(select(func.max(TopologyLink.last_seen)))).scalar()
    lldp_capable = sum(1 for d in devices if d.snmp_enabled)
    return {"nodes": list(nodes.values()), "links": out_links, "groups": groups, "built_at": built,
            "stats": {"confirmed": sum(1 for l in out_links if l["confidence"] == "confirmed"),
                      "inferred": sum(1 for l in out_links if l["confidence"] == "inferred"), "snmp_devices": lldp_capable,
                      "manual": sum(1 for l in out_links if l["kind"] == "manual"),
                      "unmanaged_switches": sum(1 for d in devices if d.device_type in ("switch", "managed_switch")
                                                and (d.management_mode == "unmanaged" or d.inventory_only))},
            "legend": {
                "lldp": "Confirmed: LLDP neighbor table", "cdp": "Confirmed: CDP neighbor table",
                "fdb": "Confirmed: only MAC learned on that switch port",
                "fdb_shared": "Inferred: MAC is behind a switch port shared with other MACs",
                "route": "Inferred: default route of the monitoring host (layer 3)",
                "subnet": "Inferred: same IP subnet as the gateway, no layer-2 evidence",
                "manual": "Manual association (dashed unless a user marked it physically verified)",
                "wan": "Inferred: Internet upstream of the default gateway",
            }}


@topology_router.post("/rebuild")
async def rebuild_topology(request: Request, user: User = Depends(require_operator), db: AsyncSession = Depends(get_session)):
    limiter.check(f"topology:{user.id}", 10, 60)
    res = await topology.build(db)
    await db.commit()
    return res


# =========================================================================== security & exposure
@security_router.get("/summary")
async def security_summary(_: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    now = datetime.now(timezone.utc)
    d1, d7 = now - timedelta(days=1), now - timedelta(days=7)

    async def scalar(q):
        return (await db.execute(q)).scalar() or 0

    ip_total = await scalar(select(func.count()).select_from(IPAddress).where(IPAddress.status == "online"))
    unapproved = await scalar(select(func.count()).select_from(IPAddress).where(IPAddress.approved.is_(False), IPAddress.excluded.is_(False),
                                                                                  IPAddress.status == "online"))
    unknown = await scalar(select(func.count()).select_from(IPAddress).where(IPAddress.device_type == "unknown", IPAddress.status == "online"))
    new_24h = await scalar(select(func.count()).select_from(IPAddress).where(IPAddress.first_seen >= d1))
    new_7d = await scalar(select(func.count()).select_from(IPAddress).where(IPAddress.first_seen >= d7))
    conflicts = await scalar(select(func.count()).select_from(IPConflict).where(IPConflict.status == "active"))

    async def ev_count(types, since):
        return await scalar(select(func.count()).select_from(Event).where(Event.type.in_(types), Event.ts >= since))

    open_ports = await scalar(select(func.count()).select_from(ServiceRecord).where(ServiceRecord.state == "open"))
    not_baseline = await scalar(select(func.count()).select_from(ServiceRecord).where(ServiceRecord.state == "open", ServiceRecord.baseline.is_(False)))
    risky = (await db.execute(select(ServiceRecord).where(ServiceRecord.state == "open", ServiceRecord.port.in_(list(portscan.RISKY_SERVICES)))
                              .order_by(cast(ServiceRecord.ip, INET), ServiceRecord.port).limit(200))).scalars().all()
    expiring = (await db.execute(select(ServiceRecord).where(ServiceRecord.state == "open", ServiceRecord.tls.is_not(None)))).scalars().all()
    certs = sorted([{"ip": s.ip, "port": s.port, "subject": (s.tls or {}).get("subject"), "issuer": (s.tls or {}).get("issuer"),
                     "not_after": (s.tls or {}).get("not_after"), "days_left": (s.tls or {}).get("days_left")}
                    for s in expiring if (s.tls or {}).get("not_after")], key=lambda c: c["days_left"] if c["days_left"] is not None else 1e9)
    alerts = (await db.execute(select(Alert.type, Alert.severity, func.count()).where(Alert.status != "resolved", Alert.type.in_(SECURITY_ALERT_TYPES))
                               .group_by(Alert.type, Alert.severity))).all()
    timeline = (await db.execute(text("""
        SELECT date_bin('1 day', ts, '2000-01-01'::timestamptz) AS day, type, count(*) FROM events
        WHERE ts >= :since AND type = ANY(:types) GROUP BY 1, 2 ORDER BY 1"""), {"since": now - timedelta(days=30), "types": SECURITY_EVENT_TYPES})).all()
    scanned = await scalar(select(func.count(func.distinct(ServiceRecord.ip))))
    hosts_names = {r.ip: r.hostname for r in (await db.execute(select(IPAddress).where(IPAddress.ip.in_([s.ip for s in risky] or [""])))).scalars()}
    return {
        "inventory": {"online": ip_total, "unapproved": unapproved, "unknown_type": unknown, "new_24h": new_24h, "new_7d": new_7d,
                      "active_conflicts": conflicts},
        "changes_7d": {
            "new_devices": await ev_count(["device_discovered"], d7), "disappeared": await ev_count(["device_disappeared"], d7),
            "mac_changes": await ev_count(["mac_changed", "neighbor_mac_changed"], d7), "ip_changes": await ev_count(["ip_changed"], d7),
            "new_ports": await ev_count(["port_opened"], d7), "closed_ports": await ev_count(["port_closed"], d7),
            "service_changes": await ev_count(["service_changed"], d7), "new_neighbors": await ev_count(["neighbor_new"], d7),
        },
        "exposure": {"open_ports": open_ports, "not_in_baseline": not_baseline, "hosts_scanned": scanned,
                     "risky_services": [{**to_dict(s), "label": portscan.RISKY_SERVICES[s.port], "hostname": hosts_names.get(s.ip)} for s in risky]},
        "certificates": certs[:50],
        "open_alerts": [{"type": t, "severity": sev, "count": c} for t, sev, c in alerts],
        "timeline": [{"day": d, "type": t, "count": c} for d, t, c in timeline],
    }


@security_router.get("/unapproved")
async def unapproved(pg: tuple[int, int] = Depends(page_params), _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    page, size = pg
    q = select(IPAddress).where(IPAddress.approved.is_(False), IPAddress.excluded.is_(False), IPAddress.status == "online")
    total = (await db.execute(select(func.count()).select_from(q.subquery()))).scalar()
    rows = (await db.execute(q.order_by(IPAddress.first_seen.desc().nulls_last()).offset((page - 1) * size).limit(size))).scalars().all()
    return {"total": total, "items": [to_dict(r) for r in rows]}


class ApproveIn(BaseModel):
    ips: list[str] | None = Field(None, max_length=5000)
    all_online: bool = False
    approved: bool = True


@security_router.post("/approve")
async def approve(body: ApproveIn, request: Request, user: User = Depends(require_operator), db: AsyncSession = Depends(get_session)):
    now = datetime.now(timezone.utc)
    if body.all_online:
        rows = (await db.execute(select(IPAddress).where(IPAddress.status == "online"))).scalars().all()
    elif body.ips:
        ips = [str(parse_ip(i)) for i in body.ips]
        rows = (await db.execute(select(IPAddress).where(IPAddress.ip.in_(ips)))).scalars().all()
    else:
        raise HTTPException(400, "Provide ips or all_online")
    from ..services.alerting import resolve_alert

    for r in rows:
        r.approved = body.approved
        r.approved_by, r.approved_at = (user.username, now) if body.approved else (None, None)
        if body.approved:
            await resolve_alert(db, f"new_device:{r.mac or r.ip}", by=user.username, note="approved")
            await resolve_alert(db, f"unknown_device:{r.mac or r.ip}", by=user.username, note="approved")
    await audit(db, "devices_approved" if body.approved else "devices_unapproved", user, f"{len(rows)} addresses",
                {"all_online": body.all_online, "ips": (body.ips or [])[:50]}, request)
    await db.commit()
    return {"updated": len(rows)}


@security_router.get("/events")
async def security_events(tr: TimeRange = Depends(), limit: int = Query(500, le=5000), _: User = Depends(require_viewer),
                          db: AsyncSession = Depends(get_session)):
    q = select(Event).where(Event.type.in_(SECURITY_EVENT_TYPES), Event.ts >= tr.start, Event.ts <= tr.end).order_by(Event.ts.desc()).limit(limit)
    return [to_dict(e) for e in (await db.execute(q)).scalars()]


# =========================================================================== ARP & neighbors
@neighbors_router.get("")
async def neighbors_current(include_failed: bool = False, _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    raw = await netinfo.neighbors()
    # FAILED/INCOMPLETE entries are resolution attempts that got no answer (no MAC); hidden unless asked for
    failed = [n for n in raw if not n.get("mac") or any(x in (n.get("state") or "").upper() for x in ("FAILED", "INCOMPLETE"))]
    live = raw if include_failed else [n for n in raw if n not in failed]
    ips = [n["ip"] for n in live if n.get("ip")]
    hist = {}
    for e in (await db.execute(select(NeighborEntry).where(NeighborEntry.ip.in_(ips or [""])))).scalars():
        hist.setdefault(e.ip, []).append(e)
    recs = {r.ip: r for r in (await db.execute(select(IPAddress).where(IPAddress.ip.in_(ips or [""])))).scalars()}
    dev_names = {d.ip: (d.id, d.name) for d in (await db.execute(select(Device).where(Device.ip.in_(ips or [""])))).scalars()}
    out = []
    for n in live:
        mac = (n.get("mac") or "").lower() or None
        h = hist.get(n.get("ip"), [])
        cur = next((e for e in h if e.mac == mac), None)
        rec = recs.get(n.get("ip"))
        out.append({**n, "vendor": oui.lookup(mac) if mac else None, "first_seen": cur.first_seen if cur else None,
                    "macs_seen": len({e.mac for e in h}), "hostname": rec.hostname if rec else None,
                    "device_id": dev_names.get(n.get("ip"), (rec.device_id if rec else None, None))[0],
                    "device_name": dev_names.get(n.get("ip"), (None, None))[1], "in_ipam": rec is not None, "approved": rec.approved if rec else None})
    return {"entries": out, "duplicates": _dupes(out), "failed_hidden": 0 if include_failed else len(failed)}


def _dupes(entries: list[dict]) -> list[dict]:
    by_mac: dict[str, list[str]] = {}
    for e in entries:
        if e.get("mac") and e["family"] == "ipv4":
            by_mac.setdefault(e["mac"], []).append(e["ip"])
    # one MAC answering for many IPs is normal for routers/proxies; reported for information
    return [{"mac": m, "ips": ips, "vendor": oui.lookup(m)} for m, ips in by_mac.items() if len(ips) > 1]


@neighbors_router.get("/history")
async def neighbors_history(ip: str | None = None, mac: str | None = None, tr: TimeRange = Depends(), limit: int = Query(1000, le=10000),
                            _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    q = select(NeighborEntry).where(NeighborEntry.last_seen >= tr.start, NeighborEntry.first_seen <= tr.end)
    if ip:
        q = q.where(NeighborEntry.ip == ip)
    if mac:
        q = q.where(NeighborEntry.mac == mac.lower())
    rows = (await db.execute(q.order_by(NeighborEntry.last_seen.desc()).limit(limit))).scalars().all()
    multi = (await db.execute(select(NeighborEntry.ip, func.count(func.distinct(NeighborEntry.mac))).group_by(NeighborEntry.ip)
                              .having(func.count(func.distinct(NeighborEntry.mac)) > 1))).all()
    return {"entries": [to_dict(r) for r in rows], "ips_with_multiple_macs": [{"ip": i, "macs": c} for i, c in multi]}


@neighbors_router.get("/snapshots")
async def neighbor_snapshots(tr: TimeRange = Depends(), _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    rows = (await db.execute(select(NeighborSnapshot).where(NeighborSnapshot.ts >= tr.start, NeighborSnapshot.ts <= tr.end)
                             .order_by(NeighborSnapshot.ts).limit(5000))).scalars()
    return [to_dict(r) for r in rows]


@neighbors_router.get("/compare")
async def neighbors_compare(at: datetime, _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    """Pairs present at `at` versus now: what appeared, what disappeared."""
    at = at if at.tzinfo else at.replace(tzinfo=timezone.utc)
    then = {(e.ip, e.mac) for e in (await db.execute(select(NeighborEntry).where(NeighborEntry.first_seen <= at,
                                                                                    NeighborEntry.last_seen >= at - timedelta(minutes=10)))).scalars()}
    now = datetime.now(timezone.utc)
    current = {(e.ip, e.mac) for e in (await db.execute(select(NeighborEntry).where(NeighborEntry.last_seen >= now - timedelta(minutes=10)))).scalars()}
    fmt = lambda pairs: [{"ip": i, "mac": m, "vendor": oui.lookup(m)} for i, m in sorted(pairs)]  # noqa: E731
    return {"at": at, "appeared": fmt(current - then), "disappeared": fmt(then - current), "unchanged": len(current & then)}


@neighbors_router.get("/export.csv")
async def neighbors_export(_: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    rows = [to_dict(r) for r in (await db.execute(select(NeighborEntry).order_by(NeighborEntry.ip, NeighborEntry.first_seen))).scalars()]
    return csv_response(rows, f"nextrace-neighbors-{datetime.now(timezone.utc):%Y%m%d-%H%M}.csv",
                        ["ip", "mac", "vendor", "family", "interface", "state", "first_seen", "last_seen", "seen_count"])


# =========================================================================== DNS intelligence
class DNSServerIn(BaseModel):
    address: str
    name: str | None = Field(None, max_length=128)
    enabled: bool = True
    test_name: str = Field("example.com", min_length=1, max_length=253)
    record_type: str = Field("A", pattern="^(A|AAAA|CNAME|MX|NS|TXT|SOA|PTR)$")
    interval_s: int = Field(60, ge=15, le=86400)
    timeout_s: float = Field(3.0, ge=0.5, le=15)
    failure_threshold: int = Field(3, ge=1, le=20)


class DNSServerPatch(BaseModel):
    name: str | None = Field(None, max_length=128)
    enabled: bool | None = None
    test_name: str | None = Field(None, min_length=1, max_length=253)
    record_type: str | None = Field(None, pattern="^(A|AAAA|CNAME|MX|NS|TXT|SOA|PTR)$")
    interval_s: int | None = Field(None, ge=15, le=86400)
    timeout_s: float | None = Field(None, ge=0.5, le=15)
    failure_threshold: int | None = Field(None, ge=1, le=20)


def _check_name(n: str) -> str:
    n = n.strip()
    from ..services.validation import is_hostname

    if n.startswith("-") or not (is_hostname(n) or _is_ip(n)):
        raise HTTPException(400, "Invalid DNS name")
    return n


def _is_ip(v: str) -> bool:
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


@dns_router.get("/servers")
async def dns_servers(_: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    rows = (await db.execute(select(DNSServer).order_by(DNSServer.id))).scalars().all()
    since = datetime.now(timezone.utc) - timedelta(hours=24)
    stats = {r[0]: r[1:] for r in (await db.execute(
        select(DNSCheck.server_id, func.count(), func.count().filter(DNSCheck.ok.is_(True)), func.avg(DNSCheck.response_ms),
               func.max(DNSCheck.response_ms)).where(DNSCheck.ts >= since).group_by(DNSCheck.server_id))).all()}
    out = []
    for r in rows:
        n, ok, avg, mx = stats.get(r.id, (0, 0, None, None))
        out.append({**to_dict(r), "checks_24h": n, "availability_24h": round(100 * ok / n, 2) if n else None,
                    "avg_ms_24h": round(avg, 2) if avg is not None else None, "max_ms_24h": mx})
    cfg = netinfo.dns_config()
    return {"servers": out, "system": cfg}


@dns_router.post("/servers")
async def add_dns_server(body: DNSServerIn, request: Request, user: User = Depends(require_admin), db: AsyncSession = Depends(get_session)):
    addr = str(parse_ip(body.address))
    if (await db.execute(select(DNSServer).where(DNSServer.address == addr))).scalar_one_or_none():
        raise HTTPException(409, "This DNS server is already monitored")
    data = body.model_dump()
    data["address"], data["test_name"] = addr, _check_name(body.test_name)
    s = DNSServer(**data)
    db.add(s)
    await audit(db, "dns_server_added", user, addr, None, request)
    await db.commit()
    return to_dict(s)


@dns_router.patch("/servers/{sid}")
async def patch_dns_server(sid: int, body: DNSServerPatch, request: Request, user: User = Depends(require_admin), db: AsyncSession = Depends(get_session)):
    s = await db.get(DNSServer, sid)
    if not s:
        raise HTTPException(404, "DNS server not found")
    data = body.model_dump(exclude_unset=True)
    if data.get("test_name"):
        data["test_name"] = _check_name(data["test_name"])
    for k, v in data.items():
        setattr(s, k, v)
    await audit(db, "dns_server_updated", user, s.address, data, request)
    await db.commit()
    return to_dict(s)


@dns_router.delete("/servers/{sid}")
async def delete_dns_server(sid: int, request: Request, user: User = Depends(require_admin), db: AsyncSession = Depends(get_session)):
    s = await db.get(DNSServer, sid)
    if not s:
        raise HTTPException(404, "DNS server not found")
    await db.delete(s)
    await audit(db, "dns_server_deleted", user, s.address, None, request)
    await db.commit()
    return {"ok": True}


@dns_router.post("/servers/{sid}/test")
async def test_dns_server(sid: int, user: User = Depends(require_operator), db: AsyncSession = Depends(get_session)):
    s = await db.get(DNSServer, sid)
    if not s:
        raise HTTPException(404, "DNS server not found")
    limiter.check(f"dns_test:{user.id}", 30, 60)
    r = await dnsmon.check_server(s)
    await dnsmon.apply(db, s, r, datetime.now(timezone.utc))
    await db.commit()
    return r


@dns_router.get("/servers/{sid}/checks")
async def dns_checks(sid: int, tr: TimeRange = Depends(), _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    rows = (await db.execute(select(DNSCheck).where(DNSCheck.server_id == sid, DNSCheck.ts >= tr.start, DNSCheck.ts <= tr.end)
                             .order_by(DNSCheck.ts).limit(20000))).scalars()
    return [to_dict(r) for r in rows]


@dns_router.get("/history")
async def dns_history(limit: int = Query(200, le=2000), _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    rows = (await db.execute(select(DiagnosticRun).where(DiagnosticRun.tool.in_(["dns", "dns_compare", "dns_multi"]))
                             .order_by(DiagnosticRun.ts.desc()).limit(limit))).scalars()
    return [to_dict(r) for r in rows]


@dns_router.get("/failures")
async def dns_failures(tr: TimeRange = Depends(), _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    rows = (await db.execute(select(DNSCheck, DNSServer.address).join(DNSServer, DNSServer.id == DNSCheck.server_id)
                             .where(DNSCheck.ok.is_(False), DNSCheck.ts >= tr.start, DNSCheck.ts <= tr.end)
                             .order_by(DNSCheck.ts.desc()).limit(1000))).all()
    return [{**to_dict(c), "server": a} for c, a in rows]


@dns_router.get("/local")
async def dns_local(name: str | None = Query(None, max_length=253), _: User = Depends(require_viewer)):
    """The monitoring host's resolver configuration, /etc/hosts and a lookup through the system resolver."""
    import asyncio
    import socket
    import time as _t
    from pathlib import Path

    from ..services.proc import host_root_path

    hosts = []
    for p in dict.fromkeys([host_root_path("/etc/hosts"), "/etc/hosts"]):
        try:
            for line in Path(p).read_text().splitlines():
                line = line.split("#", 1)[0].strip()
                if line:
                    parts = line.split()
                    hosts.append({"ip": parts[0], "names": parts[1:], "file": p})
            break
        except OSError:
            continue
    out: dict = {"config": netinfo.dns_config(), "hosts": hosts[:500]}
    if name:
        n = _check_name(name)
        t0 = _t.perf_counter()
        try:
            infos = await asyncio.wait_for(asyncio.get_running_loop().getaddrinfo(n, None, type=socket.SOCK_STREAM), 5)
            out["lookup"] = {"name": n, "addresses": sorted({i[4][0] for i in infos}), "status": "ok"}
        except (socket.gaierror, asyncio.TimeoutError) as e:
            out["lookup"] = {"name": n, "addresses": [], "status": "failed", "error": str(e)[:200] or "timeout"}
        out["lookup"]["response_ms"] = round((_t.perf_counter() - t0) * 1000, 2)
    return out


# =========================================================================== Wi-Fi
@wifi_router.get("")
async def wifi_info(_: User = Depends(require_viewer)):
    return await wifi.info()


# =========================================================================== flows
@flows_router.get("/status")
async def flow_status(_: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    cfg = await get_section(db, "flows")
    rt = (await db.execute(select(Setting).where(Setting.key == "_flows_runtime"))).scalar_one_or_none()
    exporters = (await db.execute(select(FlowExporter).order_by(FlowExporter.last_seen.desc()))).scalars().all()
    last = (await db.execute(select(func.max(FlowMinute.ts)))).scalar()
    runtime = dict(rt.value) if rt else None
    health = "disabled" if not cfg.get("enabled") else "starting"
    if runtime:
        health = runtime.get("health") or health
        try:
            age = (datetime.now(timezone.utc) - datetime.fromisoformat(runtime["updated_at"])).total_seconds()
        except (KeyError, TypeError, ValueError):
            age = None
        # The worker writes this row every 10 s. A stale row means the worker is down, not that exporters are silent.
        if cfg.get("enabled") and (age is None or age > 90):
            health = "worker_not_reporting"
        elif cfg.get("enabled") != runtime.get("enabled"):
            health = "starting"  # setting just changed; the worker applies it within ~10 s
        runtime["age_s"] = age
    return {"config": cfg, "runtime": runtime, "health": health, "exporters": [to_dict(e) for e in exporters], "last_data": last,
            "explanation": ("Per-device traffic needs flow export (NetFlow v5/v9, IPFIX or sFlow) from a router, firewall or switch. "
                            "Without it NexTrace only measures interfaces it can read counters from: the monitoring host's own "
                            "interfaces and SNMP-polled device interfaces.")}


async def _flow_query(db, tr: TimeRange, by: str, ip: str | None, exporter_id: int | None, limit: int):
    where = ["ts >= :start", "ts <= :end"]
    params: dict = {"start": tr.start, "end": tr.end, "limit": limit}
    if ip:
        where.append("(src_ip = :ip OR dst_ip = :ip)")
        params["ip"] = ip
    if exporter_id:
        where.append("exporter_id = :ex")
        params["ex"] = exporter_id
    w = " AND ".join(where)
    if by == "src":
        sql = f"SELECT src_ip AS key, sum(bytes) b, sum(packets) p, sum(flows) f FROM flow_minutes WHERE {w} GROUP BY 1 ORDER BY 2 DESC LIMIT :limit"
    elif by == "dst":
        sql = f"SELECT dst_ip AS key, sum(bytes) b, sum(packets) p, sum(flows) f FROM flow_minutes WHERE {w} GROUP BY 1 ORDER BY 2 DESC LIMIT :limit"
    elif by == "port":
        sql = f"SELECT protocol || '/' || port AS key, sum(bytes) b, sum(packets) p, sum(flows) f FROM flow_minutes WHERE {w} GROUP BY protocol, port ORDER BY 2 DESC LIMIT :limit"
    elif by == "conversation":
        sql = (f"SELECT src_ip || ' → ' || dst_ip || ' ' || protocol || '/' || port AS key, sum(bytes) b, sum(packets) p, sum(flows) f "
               f"FROM flow_minutes WHERE {w} GROUP BY src_ip, dst_ip, protocol, port ORDER BY 2 DESC LIMIT :limit")
    else:
        raise HTTPException(400, "by must be src, dst, port or conversation")
    return [{"key": k, "bytes": int(b), "packets": int(p), "flows": int(f)} for k, b, p, f in (await db.execute(text(sql), params)).all()]


@flows_router.get("/top")
async def flow_top(by: str = "src", ip: str | None = None, exporter_id: int | None = None, limit: int = Query(25, le=500),
                   tr: TimeRange = Depends(), _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    if ip:
        ip = str(parse_ip(ip))
    return await _flow_query(db, tr, by, ip, exporter_id, limit)


@flows_router.get("/series")
async def flow_series(ip: str | None = None, tr: TimeRange = Depends(), _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    span = (tr.end - tr.start).total_seconds()
    bucket = max(60, int(span / 300) // 60 * 60)
    params: dict = {"start": tr.start, "end": tr.end, "b": bucket}
    if ip:
        ip = str(parse_ip(ip))
        params["ip"] = ip
        sql = """SELECT date_bin(make_interval(secs => :b), ts, TIMESTAMPTZ '2000-01-01') t,
                 sum(bytes) FILTER (WHERE dst_ip = :ip) AS rx, sum(bytes) FILTER (WHERE src_ip = :ip) AS tx
                 FROM flow_minutes WHERE ts >= :start AND ts <= :end AND (src_ip = :ip OR dst_ip = :ip) GROUP BY 1 ORDER BY 1"""
    else:
        sql = """SELECT date_bin(make_interval(secs => :b), ts, TIMESTAMPTZ '2000-01-01') t, sum(bytes) AS rx, NULL AS tx
                 FROM flow_minutes WHERE ts >= :start AND ts <= :end GROUP BY 1 ORDER BY 1"""
    rows = (await db.execute(text(sql), params)).all()
    return {"bucket_s": bucket, "points": [{"ts": t, "rx_bps": (rx or 0) * 8 / bucket if rx is not None else None,
                                             "tx_bps": (tx or 0) * 8 / bucket if tx is not None else None} for t, rx, tx in rows]}

