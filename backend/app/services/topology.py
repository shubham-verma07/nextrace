"""Evidence-based network topology.

Links are only *confirmed* when a device itself reports them:
  * ``lldp`` / ``cdp``  - neighbor tables read over SNMP (both ends known)
  * ``fdb``             - a switch learned exactly one MAC address on a port that is not an
                          LLDP/CDP uplink, so that host is attached to that port
Everything else is *inferred* and drawn differently:
  * ``fdb_shared``      - the MAC is behind a switch port together with other MACs
                          (another switch, an AP or a hypervisor is in between)
  * ``route``           - the monitoring host's default route points at the gateway
  * ``subnet``          - same IP subnet as the gateway; no layer-2 evidence at all
User-maintained links (``device_links`` table, kind ``manual``) are *inferred* (dashed) unless the user marked
them physically verified; they are how endpoints are attached to an unmanaged switch, which exposes nothing.
LLDP frames heard passively by the monitoring host (kind ``lldp``) confirm its own uplink.
ARP/neighbor-table entries are never treated as proof of a physical connection.
"""
from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from datetime import datetime, timezone

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import Device, DeviceLink, Interface, IPAddress, PassiveObservation, SNMPMacEntry, SNMPNeighbor, Subnet, TopologyLink
from . import netinfo


def _short(name: str | None) -> str | None:
    if not name:
        return None
    return re.split(r"[.\s(]", name.strip().lower(), maxsplit=1)[0] or None


def _norm_mac(v: str | None) -> str | None:
    if not v:
        return None
    h = re.sub(r"[^0-9a-fA-F]", "", v)
    if len(h) != 12:
        return None
    return ":".join(h[i:i + 2] for i in range(0, 12, 2)).lower()


async def build(db: AsyncSession) -> dict:
    now = datetime.now(timezone.utc)
    devices = (await db.execute(select(Device))).scalars().all()
    ips = (await db.execute(select(IPAddress).where(IPAddress.status == "online"))).scalars().all()
    subnets = (await db.execute(select(Subnet))).scalars().all()
    ifaces = (await db.execute(select(Interface).where(Interface.source == "snmp"))).scalars().all()

    ip_node: dict[str, str] = {}
    mac_node: dict[str, str] = {}
    name_node: dict[str, str] = {}
    for d in devices:
        nid = f"dev:{d.id}"
        if d.ip:
            ip_node[d.ip] = nid
        if d.mac:
            mac_node[d.mac.lower()] = nid
        for n in (d.name, d.hostname, (d.snmp_info or {}).get("name")):
            if _short(n):
                name_node.setdefault(_short(n), nid)
        for a in (d.snmp_info or {}).get("ip_addresses") or []:
            if a.get("ip"):
                ip_node.setdefault(a["ip"], nid)
    for i in ifaces:
        if i.mac and i.device_id:
            mac_node.setdefault(i.mac.lower(), f"dev:{i.device_id}")
    for r in ips:
        if r.ip not in ip_node:
            ip_node[r.ip] = f"ip:{r.ip}"
        if r.mac and r.mac.lower() not in mac_node:
            mac_node[r.mac.lower()] = ip_node[r.ip]

    links: dict[tuple, dict] = {}

    def add(a: str, ap: str | None, b: str, bp: str | None, kind: str, conf: str, ev: dict) -> None:
        if a == b:
            return
        if b < a:
            a, ap, b, bp = b, bp, a, ap
        key = (a, b, kind)
        cur = links.get(key)
        if cur is None:
            links[key] = {"a_node": a, "a_port": ap, "b_node": b, "b_port": bp, "kind": kind, "confidence": conf, "evidence": ev}
        else:  # both ends reported the same link: keep any port names we were missing
            cur["a_port"] = cur["a_port"] or ap
            cur["b_port"] = cur["b_port"] or bp
            cur["evidence"].setdefault("also", []).append(ev.get("source"))

    # 1) LLDP / CDP
    neighbors = (await db.execute(select(SNMPNeighbor))).scalars().all()
    uplink_ports: dict[int, set[str]] = defaultdict(set)
    for nb in neighbors:
        local = f"dev:{nb.device_id}"
        remote = None
        how = None
        if nb.remote_address and nb.remote_address in ip_node:
            remote, how = ip_node[nb.remote_address], f"management address {nb.remote_address}"
        if remote is None and _norm_mac(nb.remote_chassis) in mac_node:
            remote, how = mac_node[_norm_mac(nb.remote_chassis)], f"chassis ID {nb.remote_chassis}"
        if remote is None and _short(nb.remote_name) in name_node:
            remote, how = name_node[_short(nb.remote_name)], f"system name {nb.remote_name}"
        if remote is None:
            label = nb.remote_name or nb.remote_chassis or nb.remote_address or "unknown neighbor"
            remote, how = f"ext:{label[:80]}", "not in inventory"
        if nb.local_port:
            uplink_ports[nb.device_id].add(nb.local_port)
        add(local, nb.local_port, remote, nb.remote_port, nb.protocol, "confirmed",
            {"source": f"{nb.protocol.upper()} neighbor table of device {nb.device_id}", "matched_by": how,
             "remote_name": nb.remote_name, "remote_platform": nb.remote_platform, "seen_at": nb.seen_at.isoformat()})

    # 2) switch forwarding tables
    fdb = (await db.execute(select(SNMPMacEntry).where(SNMPMacEntry.entry_status.in_(["learned", None])))).scalars().all()
    by_port: dict[tuple[int, str], set[str]] = defaultdict(set)
    for e in fdb:
        port = e.if_name or (f"bridge port {e.bridge_port}" if e.bridge_port else None)
        if port:
            by_port[(e.device_id, port)].add(e.mac.lower())
    confirmed_nodes: set[str] = set()
    for (sw, port), macs in by_port.items():
        if port in uplink_ports.get(sw, set()) or len(macs) != 1:
            continue
        mac = next(iter(macs))
        node = mac_node.get(mac)
        if node and node != f"dev:{sw}":
            add(f"dev:{sw}", port, node, None, "fdb", "confirmed",
                {"source": f"forwarding table of device {sw}", "detail": f"only MAC learned on {port}: {mac}"})
            confirmed_nodes.add(node)
    for (sw, port), macs in by_port.items():
        if port in uplink_ports.get(sw, set()) or len(macs) < 2:
            continue
        for mac in macs:
            node = mac_node.get(mac)
            if node and node not in confirmed_nodes and node != f"dev:{sw}":
                add(f"dev:{sw}", port, node, None, "fdb_shared", "inferred",
                    {"source": f"forwarding table of device {sw}",
                     "detail": f"{mac} is one of {len(macs)} MACs behind {port}; another switch or AP is likely in between"})

    # 3) monitoring host -> default gateway (layer-3 next hop, not a physical link)
    pn = await netinfo.primary_network()
    local_ifaces = await netinfo.list_interfaces()
    local_ips = {a["address"] for i in local_ifaces for a in i["ipv4"] + i["ipv6"]}
    host_node = next((ip_node[ip] for ip in [pn.get("ip"), *sorted(local_ips)] if ip and ip_node.get(ip, "").startswith("dev:")), "host")
    for ip in local_ips:
        ip_node[ip] = host_node
    gw_node = ip_node.get(pn.get("gateway") or "")
    if gw_node:
        add(host_node, pn.get("interface"), gw_node, None, "route", "inferred",
            {"source": "routing table of the monitoring host", "detail": f"default route via {pn.get('gateway')}"})

    # 3b) LLDP frames heard by the monitoring host itself: confirmed uplink of the host
    for o in (await db.execute(select(PassiveObservation).where(PassiveObservation.kind == "lldp"))).scalars():
        det = o.details or {}
        peer = (ip_node.get(o.ip or "") or mac_node.get(o.mac) or mac_node.get(_norm_mac(det.get("chassis_id")) or "")
                or name_node.get(_short(o.hostname) or ""))
        if peer is None:
            peer = f"ext:{(o.hostname or det.get('chassis_id') or o.mac)[:80]}"
        add(host_node, o.interface, peer, det.get("port_id") or det.get("port_description"), "lldp", "confirmed",
            {"source": "LLDP frame received by the monitoring host", "remote_name": o.hostname,
             "remote_description": det.get("system_description"), "seen_at": o.last_seen.isoformat()})

    # 3c) user-maintained links (e.g. endpoints attached to an unmanaged switch)
    manual_children: set[str] = set()
    for ml in (await db.execute(select(DeviceLink))).scalars():
        a, b = f"dev:{ml.parent_id}", f"dev:{ml.child_id}"
        add(a, ml.parent_port, b, ml.child_port, "manual", "confirmed" if ml.verified else "inferred",
            {"source": f"manual association by {ml.created_by or 'a user'}", "verified": ml.verified, "note": ml.note,
             "link_id": ml.id, "parent": a, "child": b,
             "detail": "physically verified by a user" if ml.verified else
                       "associated manually; the physical connection cannot be verified automatically (no LLDP/CDP/SNMP data)"})
        manual_children.add(b)

    # 4) everything without layer-2 evidence hangs off its subnet's gateway (inferred)
    has_l2 = {n for l in links.values() for n in (l["a_node"], l["b_node"]) if l["kind"] in ("lldp", "cdp", "fdb", "fdb_shared")}
    has_l2 |= manual_children
    nets = []
    for s in subnets:
        try:
            nets.append((ipaddress.ip_network(s.cidr), s))
        except ValueError:
            continue
    nets.sort(key=lambda x: -x[0].prefixlen)

    def subnet_of(ip: str):
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return None
        return next((s for n, s in nets if a in n), None)

    host_subnets = {}
    for i in local_ifaces:
        for a in i["ipv4"]:
            if a.get("network"):
                host_subnets[a["network"]] = i["name"]
    node_ips = {}
    for ip, n in ip_node.items():
        node_ips.setdefault(n, ip)
    for node, ip in node_ips.items():
        if node in has_l2:
            continue
        s = subnet_of(ip)
        if s is None:
            continue
        gw = ip_node.get(s.gateway or "") if s.gateway else None
        if gw and gw != node:
            add(gw, None, node, None, "subnet", "inferred",
                {"source": "IPAM", "detail": f"same subnet {s.cidr} as gateway {s.gateway}; no LLDP/CDP/forwarding-table evidence of the physical path"})
        elif not gw and node != host_node and s.cidr in host_subnets:
            add(host_node, host_subnets[s.cidr], node, None, "subnet", "inferred",
                {"source": "monitoring host interfaces", "detail": f"{s.cidr} is directly connected to the monitoring host on "
                                                                   f"{host_subnets[s.cidr]}; no layer-2 evidence of the physical path"})

    # replace stored links, preserving first_seen of links that persist
    old = {(l.a_node, l.b_node, l.kind): l.first_seen for l in (await db.execute(select(TopologyLink))).scalars()}
    await db.execute(delete(TopologyLink))
    for key, l in links.items():
        db.add(TopologyLink(**l, first_seen=old.get(key, now), last_seen=now))
    await db.flush()
    conf = sum(1 for l in links.values() if l["confidence"] == "confirmed")
    return {"links": len(links), "confirmed": conf, "inferred": len(links) - conf, "host_node": host_node}
