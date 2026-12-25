from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import get_session
from ..models import (
    Device,
    Event,
    Interface,
    IPAddress,
    SNMPCredential,
    SNMPMacEntry,
    SNMPMetric,
    SNMPNeighbor,
    SNMPVlan,
    TrafficSample,
    User,
)
from ..security import audit, encrypt_secret, rate_limit, require_admin, require_operator, require_viewer
from ..services import collectors, netinfo, oui, snmp
from ..services.alerting import emit_event
from ..services.validation import validate_target
from .common import TimeRange, to_dict

router = APIRouter(prefix="/api/bandwidth", tags=["bandwidth"])
snmp_router = APIRouter(prefix="/api/snmp", tags=["snmp"])
netdev_router = APIRouter(prefix="/api/network-devices", tags=["routers-switches"])


def iface_out(i: Interface, devices: dict[int, Device]) -> dict:
    d = devices.get(i.device_id) if i.device_id else None
    speed = i.speed_override_bps or i.speed_bps
    util = None
    if speed and i.rx_bps is not None:
        util = round(100 * max(i.rx_bps or 0, i.tx_bps or 0) / speed, 2)
    return {
        **to_dict(i, {"last_counters"}),
        "device_name": d.name if d else "Monitoring host",
        "device_ip": d.ip if d else None,
        "effective_speed_bps": speed,
        "util_pct": util,
        "data_source": "SNMP IF-MIB counters" if i.source == "snmp" else "Linux /proc/net/dev counters (monitoring host)",
        "counters": {k: v for k, v in (i.last_counters or {}).items() if k != "ts"},
    }


@router.get("/interfaces")
async def list_interfaces(source: str | None = None, device_id: int | None = None, include_unmonitored: bool = True,
                          _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    q = select(Interface)
    if source:
        q = q.where(Interface.source == source)
    if device_id:
        q = q.where(Interface.device_id == device_id)
    if not include_unmonitored:
        q = q.where(Interface.monitored.is_(True))
    ifaces = (await db.execute(q.order_by(Interface.source, Interface.device_id.nulls_first(), Interface.if_index, Interface.name))).scalars().all()
    devices = {d.id: d for d in (await db.execute(select(Device).where(Device.id.in_({i.device_id for i in ifaces if i.device_id} or {0})))).scalars()}
    since = datetime.now(timezone.utc) - timedelta(hours=24)
    totals = {
        r[0]: r[1:]
        for r in (await db.execute(
            select(TrafficSample.interface_id, func.sum(TrafficSample.rx_bytes), func.sum(TrafficSample.tx_bytes),
                   func.sum(TrafficSample.rx_errors + TrafficSample.tx_errors), func.sum(TrafficSample.rx_drops + TrafficSample.tx_drops))
            .where(TrafficSample.ts > since).group_by(TrafficSample.interface_id)
        )).all()
    }
    out = []
    for i in ifaces:
        o = iface_out(i, devices)
        t = totals.get(i.id)
        o["rx_bytes_24h"], o["tx_bytes_24h"], o["errors_24h"], o["drops_24h"] = (t if t else (None, None, None, None))
        out.append(o)
    return out


class IfacePatch(BaseModel):
    monitored: bool | None = None
    util_threshold_pct: float | None = Field(None, ge=1, le=100)
    speed_override_bps: int | None = Field(None, ge=1000, le=10**13)


@router.patch("/interfaces/{iface_id}")
async def update_interface(iface_id: int, body: IfacePatch, request: Request, user: User = Depends(require_operator), db: AsyncSession = Depends(get_session)):
    i = await db.get(Interface, iface_id)
    if not i:
        raise HTTPException(404, "Interface not found")
    data = body.model_dump(exclude_unset=True)
    for k, v in data.items():
        setattr(i, k, v)
    await emit_event(db, "monitoring_config_changed", f"Interface {i.name} monitoring settings changed by {user.username}",
                     device_id=i.device_id, interface_id=i.id, details={k: str(v) for k, v in data.items()})
    await audit(db, "interface_updated", user, i.name, data, request)
    await db.commit()
    return to_dict(i, {"last_counters"})


@router.get("/interfaces/{iface_id}")
async def get_interface(iface_id: int, _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    i = await db.get(Interface, iface_id)
    if not i:
        raise HTTPException(404, "Interface not found")
    devices = {i.device_id: await db.get(Device, i.device_id)} if i.device_id else {}
    events = (await db.execute(select(Event).where(Event.interface_id == i.id).order_by(Event.ts.desc()).limit(100))).scalars()
    return {**iface_out(i, devices), "status_history": [to_dict(e) for e in events]}


def _stats(points: list[dict]) -> dict:
    if not points:
        return {"rx_avg": None, "tx_avg": None, "rx_peak": None, "tx_peak": None, "rx_total": 0, "tx_total": 0, "spikes": []}
    rx = [p["rx_bps"] for p in points if p["rx_bps"] is not None]
    tx = [p["tx_bps"] for p in points if p["tx_bps"] is not None]
    rx_avg = sum(rx) / len(rx) if rx else None
    tx_avg = sum(tx) / len(tx) if tx else None
    peak_rx = max(points, key=lambda p: p.get("rx_max") or p["rx_bps"] or 0)
    peak_tx = max(points, key=lambda p: p.get("tx_max") or p["tx_bps"] or 0)
    tot_avg = (rx_avg or 0) + (tx_avg or 0)
    spikes = []
    if tot_avg > 0 and len(points) >= 10:
        for p in points:
            t = (p["rx_bps"] or 0) + (p["tx_bps"] or 0)
            if t > 3 * tot_avg and t > 1_000_000:
                spikes.append({"ts": p["ts"], "bps": t, "factor": round(t / tot_avg, 1)})
    return {
        "rx_avg": rx_avg, "tx_avg": tx_avg,
        "rx_peak": peak_rx.get("rx_max") or peak_rx["rx_bps"], "rx_peak_ts": peak_rx["ts"],
        "tx_peak": peak_tx.get("tx_max") or peak_tx["tx_bps"], "tx_peak_ts": peak_tx["ts"],
        "rx_total": sum(int(p.get("rx_bytes") or 0) for p in points), "tx_total": sum(int(p.get("tx_bytes") or 0) for p in points),
        "errors": sum(int(p.get("errors") or 0) for p in points), "drops": sum(int(p.get("drops") or 0) for p in points),
        "util_peak": max((p["util_pct"] for p in points if p.get("util_pct") is not None), default=None),
        "spikes": spikes[:100],
    }


@router.get("/series")
async def traffic_series(ids: str = Query(..., max_length=500), tr: TimeRange = Depends(), _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    try:
        id_list = [int(x) for x in ids.split(",") if x][:12]
    except ValueError:
        raise HTTPException(400, "ids must be comma-separated integers")
    ifaces = {i.id: i for i in (await db.execute(select(Interface).where(Interface.id.in_(id_list)))).scalars()}
    devices = {d.id: d for d in (await db.execute(select(Device).where(Device.id.in_({i.device_id for i in ifaces.values() if i.device_id} or {0})))).scalars()}
    res = await collectors.traffic_series(db, list(ifaces), tr.start, tr.end)
    out = []
    for iid in id_list:
        if iid not in ifaces:
            continue
        pts = res["series"].get(iid, [])
        out.append({"interface": iface_out(ifaces[iid], devices), "points": pts, "stats": _stats(pts)})
    return {"start": tr.start, "end": tr.end, "bucket_s": res["bucket_s"], "series": out}


@router.get("/summary")
async def summary(_: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    primary = await netinfo.primary_network()
    main = None
    if primary.get("interface"):
        main = (await db.execute(select(Interface).where(Interface.source == "host", Interface.name == primary["interface"]))).scalar_one_or_none()
    active = (await db.execute(select(func.count()).select_from(Interface).where(Interface.oper_status == "up", Interface.monitored.is_(True)))).scalar()
    total = (await db.execute(select(func.count()).select_from(Interface).where(Interface.monitored.is_(True)))).scalar()
    return {
        "primary_interface": primary.get("interface"),
        "download_bps": main.rx_bps if main else None,
        "upload_bps": main.tx_bps if main else None,
        "last_collection": main.last_polled if main else None,
        "source": "monitoring host interface counters" if main else None,
        "active_interfaces": active,
        "monitored_interfaces": total,
    }


# ---------------------------------------------------------------- SNMP credentials
class CredIn(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    version: str = Field(pattern="^(2c|3)$")
    community: str | None = Field(None, max_length=128)
    username: str | None = Field(None, max_length=64)
    auth_protocol: str | None = Field(None, pattern="^(MD5|SHA|SHA224|SHA256|SHA384|SHA512)$")
    auth_key: str | None = Field(None, min_length=8, max_length=128)
    priv_protocol: str | None = Field(None, pattern="^(DES|AES|AES128|AES192|AES256)$")
    priv_key: str | None = Field(None, min_length=8, max_length=128)
    port: int = Field(161, ge=1, le=65535)
    timeout_s: float = Field(2.0, ge=0.5, le=30)
    retries: int = Field(1, ge=0, le=5)


class CredPatch(BaseModel):
    name: str | None = Field(None, max_length=64)
    community: str | None = Field(None, max_length=128)
    username: str | None = Field(None, max_length=64)
    auth_protocol: str | None = Field(None, pattern="^(MD5|SHA|SHA224|SHA256|SHA384|SHA512)$")
    auth_key: str | None = Field(None, min_length=8, max_length=128)
    priv_protocol: str | None = Field(None, pattern="^(DES|AES|AES128|AES192|AES256)$")
    priv_key: str | None = Field(None, min_length=8, max_length=128)
    port: int | None = Field(None, ge=1, le=65535)
    timeout_s: float | None = Field(None, ge=0.5, le=30)
    retries: int | None = Field(None, ge=0, le=5)


def cred_out(c: SNMPCredential) -> dict:
    """Secrets are never returned; only whether they are set."""
    return {
        "id": c.id, "name": c.name, "version": c.version, "username": c.username, "security_level": c.security_level,
        "auth_protocol": c.auth_protocol, "priv_protocol": c.priv_protocol, "port": c.port, "timeout_s": c.timeout_s,
        "retries": c.retries, "has_community": bool(c.community_enc), "has_auth_key": bool(c.auth_key_enc),
        "has_priv_key": bool(c.priv_key_enc), "created_at": c.created_at,
    }


def _sec_level(c: SNMPCredential) -> None:
    if c.version == "3":
        c.security_level = "authPriv" if c.priv_key_enc and c.auth_key_enc else ("authNoPriv" if c.auth_key_enc else "noAuthNoPriv")
    else:
        c.security_level = None


@snmp_router.get("/credentials")
async def list_creds(_: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    return [cred_out(c) for c in (await db.execute(select(SNMPCredential).order_by(SNMPCredential.name))).scalars()]


@snmp_router.post("/credentials")
async def create_cred(body: CredIn, request: Request, user: User = Depends(require_admin), db: AsyncSession = Depends(get_session)):
    if body.version == "2c" and not body.community:
        raise HTTPException(400, "SNMPv2c requires a community string")
    if body.version == "3" and not body.username:
        raise HTTPException(400, "SNMPv3 requires a username")
    if body.priv_key and not body.auth_key:
        raise HTTPException(400, "SNMPv3 privacy requires authentication")
    c = SNMPCredential(
        name=body.name, version=body.version, community_enc=encrypt_secret(body.community), username=body.username,
        auth_protocol=body.auth_protocol or ("SHA" if body.auth_key else None), auth_key_enc=encrypt_secret(body.auth_key),
        priv_protocol=body.priv_protocol or ("AES" if body.priv_key else None), priv_key_enc=encrypt_secret(body.priv_key),
        port=body.port, timeout_s=body.timeout_s, retries=body.retries,
    )
    _sec_level(c)
    db.add(c)
    await audit(db, "snmp_credential_created", user, body.name, {"version": body.version}, request)
    await db.commit()
    return cred_out(c)


@snmp_router.patch("/credentials/{cred_id}")
async def update_cred(cred_id: int, body: CredPatch, request: Request, user: User = Depends(require_admin), db: AsyncSession = Depends(get_session)):
    c = await db.get(SNMPCredential, cred_id)
    if not c:
        raise HTTPException(404, "Credential not found")
    data = body.model_dump(exclude_unset=True)
    for k in ("community", "auth_key", "priv_key"):
        if k in data:
            v = data.pop(k)
            if v:  # empty/None keeps the stored secret
                setattr(c, f"{k}_enc", encrypt_secret(v))
    for k, v in data.items():
        setattr(c, k, v)
    _sec_level(c)
    await audit(db, "snmp_credential_updated", user, c.name, {"fields": list(body.model_dump(exclude_unset=True))}, request)
    await db.commit()
    return cred_out(c)


@snmp_router.delete("/credentials/{cred_id}")
async def delete_cred(cred_id: int, request: Request, user: User = Depends(require_admin), db: AsyncSession = Depends(get_session)):
    c = await db.get(SNMPCredential, cred_id)
    if not c:
        raise HTTPException(404, "Credential not found")
    await db.delete(c)
    await audit(db, "snmp_credential_deleted", user, c.name, None, request)
    await db.commit()
    return {"ok": True}


# ---------------------------------------------------------------- routers & switches
NET_TYPES = ("router", "gateway", "switch", "managed_switch", "firewall", "access_point")


async def _latest_metrics(db: AsyncSession, ids: list[int]) -> dict[int, SNMPMetric]:
    if not ids:
        return {}
    sub = select(SNMPMetric.device_id, func.max(SNMPMetric.ts).label("ts")).where(SNMPMetric.device_id.in_(ids)).group_by(SNMPMetric.device_id).subquery()
    rows = (await db.execute(select(SNMPMetric).join(sub, (SNMPMetric.device_id == sub.c.device_id) & (SNMPMetric.ts == sub.c.ts)))).scalars()
    return {m.device_id: m for m in rows}


@netdev_router.get("")
async def list_network_devices(_: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    devs = (await db.execute(select(Device).where(or_(Device.snmp_enabled.is_(True), Device.device_type.in_(NET_TYPES))).order_by(Device.name))).scalars().all()
    counts = {
        r[0]: r[1:] for r in (await db.execute(
            select(Interface.device_id, func.count(), func.count().filter(Interface.oper_status == "up"))
            .where(Interface.source == "snmp").group_by(Interface.device_id)
        )).all()
    }
    metrics = await _latest_metrics(db, [d.id for d in devs])
    vlan_counts = dict((await db.execute(select(SNMPVlan.device_id, func.count()).group_by(SNMPVlan.device_id))).all())
    out = []
    for d in devs:
        c = counts.get(d.id, (0, 0))
        info = d.snmp_info or {}
        m = metrics.get(d.id)
        out.append({
            "id": d.id, "name": d.name, "ip": d.ip, "device_type": d.device_type, "status": d.status, "vendor": d.vendor or info.get("vendor"),
            "model": d.model, "snmp_enabled": d.snmp_enabled, "snmp_last_poll": d.snmp_last_poll, "snmp_last_error": d.snmp_last_error,
            "sys_name": info.get("name"), "sys_descr": info.get("descr"), "uptime_s": info.get("uptime_s"), "location": info.get("location"),
            "interfaces": c[0], "interfaces_up": c[1], "last_latency_ms": d.last_latency_ms, "is_gateway": d.is_gateway,
            "cpu_pct": m.cpu_pct if m else None, "mem_pct": m.mem_pct if m else None, "resources_at": m.ts if m else None,
            "vlans": vlan_counts.get(d.id, 0), "snmp_failures": d.snmp_failures, "os_name": d.os_name, "os_version": d.os_version,
        })
    return out


@netdev_router.get("/dashboard")
async def network_dashboard(_: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    devs = await list_network_devices(_, db)
    pn = await netinfo.primary_network()
    gw = None
    if pn.get("gateway"):
        rec = (await db.execute(select(IPAddress).where(IPAddress.ip == pn["gateway"]))).scalar_one_or_none()
        gdev = (await db.execute(select(Device).where(Device.ip == pn["gateway"]))).scalars().first()
        neigh = next((n for n in await netinfo.neighbors() if n.get("ip") == pn["gateway"] and n.get("mac")), None)
        mac = (rec.mac if rec else None) or (neigh["mac"] if neigh else None)
        gw = {"ip": pn["gateway"], "interface": pn.get("interface"), "mac": mac, "vendor": oui.lookup(mac) if mac else None,
              "device_id": gdev.id if gdev else None, "name": gdev.name if gdev else None, "status": gdev.status if gdev else None,
              "latency_ms": gdev.last_latency_ms if gdev else (rec.response_ms if rec else None),
              "model": gdev.model if gdev else None, "snmp": bool(gdev and gdev.snmp_enabled),
              "sys_descr": ((gdev.snmp_info or {}).get("descr") if gdev else None),
              "detection": "default route of the monitoring host"}
    ifaces = (await db.execute(select(Interface).where(Interface.source == "snmp"))).scalars().all()
    by_dev = {d["id"]: d for d in devs}
    down = [iface_out(i, {}) | {"device_name": by_dev.get(i.device_id, {}).get("name")} for i in ifaces
            if i.monitored and i.admin_status == "up" and i.oper_status not in ("up", None)]
    util = sorted([iface_out(i, {}) | {"device_name": by_dev.get(i.device_id, {}).get("name")} for i in ifaces if i.rx_bps is not None],
                  key=lambda x: -(x["util_pct"] or 0))[:10]
    since = datetime.now(timezone.utc) - timedelta(hours=24)
    err_rows = (await db.execute(
        select(TrafficSample.interface_id, func.sum(TrafficSample.rx_errors + TrafficSample.tx_errors), func.sum(TrafficSample.rx_drops + TrafficSample.tx_drops))
        .where(TrafficSample.ts >= since, TrafficSample.interface_id.in_([i.id for i in ifaces] or [0])).group_by(TrafficSample.interface_id))).all()
    iface_by_id = {i.id: i for i in ifaces}
    errors = sorted([{"interface_id": i, "name": iface_by_id[i].name, "device_name": by_dev.get(iface_by_id[i].device_id, {}).get("name"),
                      "errors_24h": int(e or 0), "drops_24h": int(dr or 0)} for i, e, dr in err_rows if (e or dr)],
                    key=lambda x: -(x["errors_24h"] + x["drops_24h"]))[:10]
    types: dict[str, int] = {}
    for d in devs:
        types[d["device_type"]] = types.get(d["device_type"], 0) + 1
    return {
        "devices": devs, "gateway": gw, "types": types,
        "snmp": {"enabled": sum(1 for d in devs if d["snmp_enabled"]), "ok": sum(1 for d in devs if d["snmp_enabled"] and not d["snmp_last_error"]),
                 "failing": sum(1 for d in devs if d["snmp_enabled"] and d["snmp_last_error"])},
        "interfaces": {"total": len(ifaces), "up": sum(1 for i in ifaces if i.oper_status == "up"), "down": down[:50]},
        "top_utilization": util, "top_errors": errors,
    }


@netdev_router.get("/{device_id}")
async def network_device(device_id: int, _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    d = await db.get(Device, device_id)
    if not d:
        raise HTTPException(404, "Device not found")
    ifaces = (await db.execute(select(Interface).where(Interface.device_id == d.id).order_by(Interface.if_index))).scalars().all()
    macs = (await db.execute(select(SNMPMacEntry).where(SNMPMacEntry.device_id == d.id).order_by(SNMPMacEntry.if_index, SNMPMacEntry.mac).limit(5000))).scalars()
    neigh = (await db.execute(select(SNMPNeighbor).where(SNMPNeighbor.device_id == d.id))).scalars()
    cred = await db.get(SNMPCredential, d.snmp_credential_id) if d.snmp_credential_id else None
    return {
        "device": to_dict(d),
        "snmp_credential": cred_out(cred) if cred else None,
        "interfaces": [iface_out(i, {d.id: d}) for i in ifaces],
        "mac_table": [{**to_dict(m), "vendor": oui.lookup(m.mac)} for m in macs],
        "neighbors": [to_dict(n) for n in neigh],
        "vlans": [to_dict(v) for v in (await db.execute(select(SNMPVlan).where(SNMPVlan.device_id == d.id).order_by(SNMPVlan.vlan_id))).scalars()],
        "resources": (lambda m: to_dict(m) if m else None)((await _latest_metrics(db, [d.id])).get(d.id)),
        "port_vlans": (d.snmp_info or {}).get("port_vlans") or {},
    }


@netdev_router.get("/{device_id}/ports")
async def switch_ports(device_id: int, _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    """Port map: every SNMP interface with status, utilization, access VLAN and what is connected to it.
    'connected' lists inventory/IPAM hosts whose MAC the switch learned on that port; a port with
    exactly one MAC is a direct attachment, more MACs mean another switch or AP is behind it."""
    d = await db.get(Device, device_id)
    if not d:
        raise HTTPException(404, "Device not found")
    ifaces = (await db.execute(select(Interface).where(Interface.device_id == d.id, Interface.source == "snmp").order_by(Interface.if_index))).scalars().all()
    fdb = (await db.execute(select(SNMPMacEntry).where(SNMPMacEntry.device_id == d.id))).scalars().all()
    macs = {m.mac for m in fdb}
    recs = {r.mac: r for r in (await db.execute(select(IPAddress).where(IPAddress.mac.in_(macs or [""])))).scalars()}
    devs = {x.mac: x for x in (await db.execute(select(Device).where(Device.mac.in_(macs or [""])))).scalars()}
    lldp = {}
    for n in (await db.execute(select(SNMPNeighbor).where(SNMPNeighbor.device_id == d.id))).scalars():
        lldp.setdefault(n.local_port, []).append({"protocol": n.protocol, "name": n.remote_name, "port": n.remote_port, "address": n.remote_address})
    by_port: dict[str, list] = {}
    for m in fdb:
        by_port.setdefault(m.if_name or "", []).append(m)
    pv = (d.snmp_info or {}).get("port_vlans") or {}
    out = []
    for i in ifaces:
        entries = by_port.get(i.name, [])
        connected = []
        for m in entries[:50]:
            dev, rec = devs.get(m.mac), recs.get(m.mac)
            connected.append({"mac": m.mac, "vendor": oui.lookup(m.mac), "vlan": m.vlan, "ip": (dev.ip if dev else rec.ip if rec else None),
                              "name": (dev.name if dev else rec.hostname if rec else None), "device_id": dev.id if dev else None})
        o = iface_out(i, {d.id: d})
        out.append({**o, "access_vlan": pv.get(i.name), "mac_count": len(entries), "connected": connected,
                    "lldp": lldp.get(i.name, []), "uplink": bool(lldp.get(i.name)) or len(entries) > 1})
    return out


@netdev_router.get("/{device_id}/metrics")
async def device_metrics(device_id: int, tr: TimeRange = Depends(), _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    rows = (await db.execute(select(SNMPMetric).where(SNMPMetric.device_id == device_id, SNMPMetric.ts >= tr.start, SNMPMetric.ts <= tr.end)
                             .order_by(SNMPMetric.ts).limit(20000))).scalars()
    return [to_dict(r) for r in rows]


@netdev_router.post("/{device_id}/poll")
async def poll_now(device_id: int, request: Request, user: User = Depends(require_operator), db: AsyncSession = Depends(get_session)):
    d = await db.get(Device, device_id)
    if not d:
        raise HTTPException(404, "Device not found")
    if not d.snmp_credential_id:
        raise HTTPException(400, "Assign an SNMP credential to this device first")
    try:
        res = await asyncio.wait_for(collectors.poll_snmp_device(db, d), 90)
    except asyncio.TimeoutError:
        raise HTTPException(504, "SNMP poll timed out")
    await audit(db, "snmp_poll", user, d.ip, None, request)
    await db.commit()
    return res


class SnmpTestIn(BaseModel):
    host: str


@snmp_router.post("/credentials/{cred_id}/test", dependencies=[Depends(rate_limit("snmp_test", 20, 60))])
async def test_cred(cred_id: int, body: SnmpTestIn, request: Request, user: User = Depends(require_operator), db: AsyncSession = Depends(get_session)):
    c = await db.get(SNMPCredential, cred_id)
    if not c:
        raise HTTPException(404, "Credential not found")
    _, ip = await validate_target(body.host, allow_public=False)
    try:
        info = await snmp.system_info(ip, snmp.SNMPAuth.from_credential(c))
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": str(e)[:300]}
    await audit(db, "snmp_test", user, ip, {"credential": c.name}, request)
    await db.commit()
    return {"ok": True, "system": info}
