"""LAN discovery, unmanaged switches, device identity, IP history and topology (acceptance tests 1-9).

Acceptance test 10 (the real Docker deployment on the real LAN) cannot run here; the Docker/permission
detection logic it relies on is covered by the unit tests at the bottom of this file.
"""
from __future__ import annotations

import socket
import struct
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import httpx
import pytest
from sqlalchemy import func, select

from app.main import app
from app.models import Alert, Device, DeviceLink, DiscoveryScan, Event, IPAddress, IPConflict, IPHistory, Subnet
from app.services import alerting, discovery, discovery_health, heartbeat, identity, netinfo, passive
from app.services.discovery import HostResult, merge_results
from app.services.settings_store import DEFAULTS

H = {"X-Requested-With": "nextrace"}
CFG = {**DEFAULTS["discovery"], "offline_after_minutes": 0}
MAC_A = "f4:8c:50:2b:41:ca"  # the MAC from the user's report (.6 -> .13)


@pytest.fixture
async def client(db):
    from app.api.auth import ensure_admin
    from app.security import limiter

    await ensure_admin(db)
    await db.commit()
    limiter._hits.clear()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
        r = await c.post("/api/auth/login", json={"username": "admin", "password": "Admin-Passw0rd!"}, headers=H)
        assert r.status_code == 200
        yield c


def host(ip, *macs, sources=("arp",), hostname=None, rtt=0.5):
    h = HostResult(ip)
    for m in macs:
        h.add_mac(m)
    h.sources = set(sources)
    h.hostname, h.hostname_source = (hostname, "dns") if hostname else (None, None)
    h.response_ms = rtt
    return h


async def scan(db, hosts: dict, cidr="192.168.1.0/24", probed=None, cfg=None, methods=("arp", "icmp")):
    s = DiscoveryScan(targets=cidr, methods=list(methods), status="running")
    db.add(s)
    await db.flush()
    res = await merge_results(db, s.id, None, cidr, hosts, cfg or CFG, set(methods), probed=probed)
    await db.commit()
    return res


DLINK = {"name": "D-Link DGS-1024D", "vendor": "D-Link", "model": "DGS-1024D", "device_type": "switch", "port_count": 24,
         "management_mode": "unmanaged", "inventory_only": True, "location": "Rack 1, office", "vlan": 1,
         "tags": ["core", "unmanaged"], "notes": "24-port unmanaged gigabit switch"}


# ------------------------------------------------------------------ 1-2: unmanaged switch registration
@pytest.mark.db
async def test_add_unmanaged_switch_without_ip_or_snmp(client, db):
    r = await client.post("/api/devices", json=DLINK, headers=H)
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["ip"] is None and d["mac"] is None
    assert d["inventory_only"] is True and d["management_mode"] == "unmanaged"
    assert d["monitor_enabled"] is False and d["snmp_enabled"] is False
    assert d["status"] == "inventory_only" and d["status_label"] == "Inventory Only"
    assert d["monitoring_capability"]["label"] == "Not Supported"
    assert d["location"] == "Rack 1, office" and d["vlan"] == 1 and d["tags"] == ["core", "unmanaged"] and d["port_count"] == 24
    assert any("heartbeat disabled" in a.lower() for a in d["adjustments"])
    assert d["uuid"]
    # the IPAM table is not polluted with an empty address
    assert (await db.execute(select(func.count()).select_from(IPAddress))).scalar() == 0

    # appears as an unmanaged switch in the inventory filters
    for cat in ("unmanaged", "switches", "inventory_only"):
        items = (await client.get("/api/devices", params={"category": cat})).json()["items"]
        assert [i["name"] for i in items] == ["D-Link DGS-1024D"], cat
    facets = (await client.get("/api/devices/facets")).json()
    assert facets["categories"]["unmanaged"] == 1 and facets["categories"]["inventory_only"] == 1


@pytest.mark.db
async def test_unmanaged_switch_cannot_enable_snmp_or_heartbeat_without_ip(client):
    body = {**DLINK, "inventory_only": False, "monitor_enabled": True, "snmp_enabled": True}
    d = (await client.post("/api/devices", json=body, headers=H)).json()
    assert d["inventory_only"] is True and d["monitor_enabled"] is False and d["snmp_enabled"] is False
    # an attempt to switch heartbeat on later is normalized again
    d2 = (await client.patch(f"/api/devices/{d['id']}", json={"monitor_enabled": True}, headers=H)).json()
    assert d2["monitor_enabled"] is False
    assert (await client.post(f"/api/devices/{d['id']}/check-now", headers=H)).status_code == 400


@pytest.mark.db
async def test_managed_switch_keeps_snmp_and_icmp(client):
    cred = (await client.post("/api/snmp/credentials", json={"name": "lab", "version": "2c", "community": "s3cret"}, headers=H)).json()
    body = {"name": "Core managed switch", "ip": "192.168.1.2", "device_type": "managed_switch", "snmp_enabled": True,
            "snmp_credential_id": cred["id"], "monitor_enabled": True}
    d = (await client.post("/api/devices", json=body, headers=H)).json()
    assert d["management_mode"] == "managed" and d["inventory_only"] is False
    assert d["monitor_enabled"] is True and d["snmp_enabled"] is True
    assert d["monitoring_capability"]["label"] == "ICMP + SNMP"
    assert d["adjustments"] == []


@pytest.mark.db
async def test_duplicate_mac_rejected(client):
    await client.post("/api/devices", json={"name": "a", "ip": "192.168.1.50", "mac": MAC_A}, headers=H)
    r = await client.post("/api/devices", json={"name": "b", "ip": "192.168.1.51", "mac": MAC_A.upper()}, headers=H)
    assert r.status_code == 409


# ------------------------------------------------------------------ 3-4: devices behind the switch appear in inventory
@pytest.mark.db
async def test_discovered_lan_devices_appear_in_inventory(client, db):
    hosts = {
        "192.168.1.1": host("192.168.1.1", "00:1a:2b:3c:4d:01", sources=("arp", "icmp")),
        "192.168.1.13": host("192.168.1.13", MAC_A, sources=("arp",), hostname="laptop-1"),
        "192.168.1.20": host("192.168.1.20", "3c:22:fb:00:00:20", sources=("arp", "icmp", "dhcp")),
        "192.168.1.30": host("192.168.1.30", sources=("icmp",)),  # routed / no MAC: temporary IP identity
    }
    res = await scan(db, hosts)
    assert res["responding"] == 4 and res["new"] == 4
    items = (await client.get("/api/devices", params={"page_size": 100})).json()["items"]
    by_ip = {i["ip"]: i for i in items}
    assert set(by_ip) == set(hosts)
    lap = by_ip["192.168.1.13"]
    assert lap["status"] == "online" and lap["mac"] == MAC_A and lap["hostname"] == "laptop-1"
    assert lap["origin"] == "discovery" and lap["discovery_tracked"] is True and lap["monitor_enabled"] is False
    assert lap["identity_source"] == "mac" and lap["monitoring_capability"]["label"] == "Discovery"
    assert lap["discovery_source"] == ["ARP", "DNS"] or "ARP" in lap["discovery_source"]
    assert by_ip["192.168.1.30"]["identity_source"] == "ip"
    assert "DHCP" in by_ip["192.168.1.20"]["discovery_source"]
    assert lap["is_new"] is True
    new = (await client.get("/api/devices", params={"category": "new"})).json()["total"]
    assert new == 4


@pytest.mark.db
async def test_ip_only_identity_upgraded_when_mac_seen(db):
    await scan(db, {"192.168.1.40": host("192.168.1.40", sources=("icmp",))})
    await scan(db, {"192.168.1.40": host("192.168.1.40", "3c:22:fb:00:00:40")})
    devs = (await db.execute(select(Device).where(Device.ip == "192.168.1.40"))).scalars().all()
    assert len(devs) == 1 and devs[0].mac == "3c:22:fb:00:00:40" and devs[0].identity_source == "mac"


# ------------------------------------------------------------------ 5-6: manual association + dashed topology links
@pytest.mark.db
async def test_manual_association_with_unmanaged_switch_is_dashed(client, db):
    sw = (await client.post("/api/devices", json=DLINK, headers=H)).json()
    router = (await client.post("/api/devices", json={"name": "Airtel Xstream Fiber", "ip": "192.168.1.1", "device_type": "router",
                                                     "is_gateway": True}, headers=H)).json()
    await scan(db, {"192.168.1.13": host("192.168.1.13", MAC_A), "192.168.1.20": host("192.168.1.20", "3c:22:fb:00:00:20")})
    ids = [d.id for d in (await db.execute(select(Device).where(Device.origin == "discovery"))).scalars()]
    r = await client.post("/api/topology/links", json={"parent_id": sw["id"], "child_ids": ids}, headers=H)
    assert r.status_code == 200, r.text
    assert sorted(r.json()["created"]) == sorted(ids)
    r = await client.post("/api/topology/links", json={"parent_id": router["id"], "child_ids": [sw["id"]]}, headers=H)
    assert r.status_code == 200
    topo = (await client.get("/api/topology")).json()
    manual = [l for l in topo["links"] if l["kind"] == "manual"]
    assert len(manual) == 3
    assert all(l["confidence"] == "inferred" for l in manual)  # dashed: nothing proved the physical path
    sw_node = f"dev:{sw['id']}"
    assert {l["target"] for l in manual if l["source"] == sw_node} == {f"dev:{i}" for i in ids}
    assert any(l["source"] == f"dev:{router['id']}" and l["target"] == sw_node for l in manual)
    node = next(n for n in topo["nodes"] if n["id"] == sw_node)
    assert node["ip"] is None and node["status"] == "inventory_only" and node["management_mode"] == "unmanaged"
    # attached endpoints no longer get a fabricated subnet link to the gateway
    assert not any(l["kind"] == "subnet" and f"dev:{ids[0]}" in (l["source"], l["target"]) for l in topo["links"])
    # no switch port was invented
    assert all(l["a_port"] is None and l["b_port"] is None for l in manual)
    assert any(n["id"] == "internet" for n in topo["nodes"])
    # a user may mark one link as physically verified -> solid
    links = (await client.get("/api/topology/links", params={"device_id": sw["id"]})).json()
    lid = next(l["id"] for l in links if l["child_id"] == ids[0])
    assert (await client.patch(f"/api/topology/links/{lid}", json={"verified": True}, headers=H)).status_code == 200
    topo = (await client.get("/api/topology")).json()
    conf = [l for l in topo["links"] if l["kind"] == "manual" and l["confidence"] == "confirmed"]
    assert len(conf) == 1 and conf[0]["target"] == f"dev:{ids[0]}"
    # loops are refused
    r = await client.post("/api/topology/links", json={"parent_id": ids[0], "child_ids": [router["id"]]}, headers=H)
    assert r.status_code == 400


# ------------------------------------------------------------------ 7: IP change with the same MAC
@pytest.mark.db
async def test_same_mac_moves_from_6_to_13(client, db):
    await scan(db, {"192.168.1.6": host("192.168.1.6", MAC_A, hostname="ws-6")})
    first = (await db.execute(select(Device).where(Device.mac == MAC_A))).scalar_one()
    uid = first.uuid
    res = await scan(db, {"192.168.1.13": host("192.168.1.13", MAC_A, hostname="ws-6")})
    assert res["ip_changes"] == 1 and res["new"] == 0
    devs = (await db.execute(select(Device).where(Device.mac == MAC_A))).scalars().all()
    assert len(devs) == 1, "no duplicate device identity"
    d = devs[0]
    assert d.ip == "192.168.1.13" and d.uuid == uid and d.status == "online"
    # IPAM: current association moved, previous one preserved in history
    old = (await db.execute(select(IPAddress).where(IPAddress.ip == "192.168.1.6"))).scalar_one()
    new = (await db.execute(select(IPAddress).where(IPAddress.ip == "192.168.1.13"))).scalar_one()
    assert new.mac == MAC_A and new.device_id == d.id
    assert old.mac is None and old.device_id is None and old.status == "offline"
    hist = (await db.execute(select(IPHistory).where(IPHistory.mac == MAC_A).order_by(IPHistory.id))).scalars().all()
    changes = [(h.ip, h.change) for h in hist]
    assert ("192.168.1.6", "first_seen") in changes  # old record kept, not overwritten
    assert ("192.168.1.13", "ip_changed") in changes and ("192.168.1.6", "ip_released") in changes
    moved = next(h for h in hist if h.change == "ip_changed")
    assert moved.old_value == "192.168.1.6" and moved.new_value == "192.168.1.13"
    ev = (await db.execute(select(Event).where(Event.type == "ip_changed"))).scalars().all()
    assert len(ev) == 1 and ev[0].details["old_ip"] == "192.168.1.6"
    # no "new device" or "MAC changed" noise for a simple move
    assert not (await db.execute(select(Alert).where(Alert.type.in_(["mac_changed"])))).scalars().all()
    assert len((await db.execute(select(Alert).where(Alert.type == "new_device"))).scalars().all()) == 1
    # history is reachable by MAC and by device through the API
    api = (await client.get("/api/ipam/history", params={"mac": MAC_A})).json()
    assert {"ip_changed", "ip_released", "first_seen"} <= {h["change"] for h in api}
    tl = (await client.get("/api/ipam/mac-timeline", params={"mac": MAC_A})).json()
    assert tl["current"] == ["192.168.1.13"] and {a["ip"] for a in tl["addresses"]} >= {"192.168.1.6", "192.168.1.13"}
    detail = (await client.get(f"/api/devices/{d.id}")).json()
    assert any(h["change"] == "ip_changed" for h in detail["ip_history"])


@pytest.mark.db
async def test_multihomed_host_is_not_a_move(db):
    await scan(db, {"192.168.1.6": host("192.168.1.6", MAC_A)})
    res = await scan(db, {"192.168.1.6": host("192.168.1.6", MAC_A), "192.168.1.7": host("192.168.1.7", MAC_A)})
    assert res["ip_changes"] == 0
    d = (await db.execute(select(Device).where(Device.mac == MAC_A))).scalar_one()
    assert d.ip == "192.168.1.6"


@pytest.mark.db
async def test_reassignment_to_a_different_mac(db):
    await scan(db, {"192.168.1.8": host("192.168.1.8", "3c:22:fb:00:00:08")})
    # another device takes .8 while the first one moved to .9
    await scan(db, {"192.168.1.8": host("192.168.1.8", "3c:22:fb:00:00:99"), "192.168.1.9": host("192.168.1.9", "3c:22:fb:00:00:08")})
    devs = {d.mac: d for d in (await db.execute(select(Device))).scalars()}
    assert devs["3c:22:fb:00:00:08"].ip == "192.168.1.9" and devs["3c:22:fb:00:00:99"].ip == "192.168.1.8"
    assert len(devs) == 2
    assert not (await db.execute(select(Alert).where(Alert.type == "mac_changed"))).scalars().all()


@pytest.mark.db
async def test_randomized_mac_flagged_and_never_merged_by_hostname(db):
    await scan(db, {"192.168.1.60": host("192.168.1.60", "3c:22:fb:00:00:60", hostname="phone")})
    await scan(db, {"192.168.1.61": host("192.168.1.61", "da:a1:19:00:00:61", hostname="phone")})
    devs = (await db.execute(select(Device).order_by(Device.id))).scalars().all()
    assert len(devs) == 2  # same hostname is not an identity
    assert devs[1].mac_randomized is True and devs[0].mac_randomized is False
    alert = (await db.execute(select(Alert).where(Alert.dedup_key == "new_device:da:a1:19:00:00:61"))).scalar_one()
    assert "randomized" in alert.message


# ------------------------------------------------------------------ 8: duplicate IP
@pytest.mark.db
async def test_duplicate_ip_conflict_detected(client, db):
    await scan(db, {"192.168.1.70": host("192.168.1.70", "3c:22:fb:00:00:70", "3c:22:fb:00:00:71")})
    c = (await db.execute(select(IPConflict))).scalar_one()
    assert c.ip == "192.168.1.70" and c.confidence == "confirmed" and len(c.macs) == 2
    api = (await client.get("/api/ipam/conflicts")).json()
    assert api[0]["ip"] == "192.168.1.70"
    assert (await db.execute(select(IPHistory).where(IPHistory.change == "conflict"))).scalar_one().ip == "192.168.1.70"
    dash = (await client.get("/api/discovery/summary")).json()
    assert dash["ip_conflicts"] == 1


# ------------------------------------------------------------------ 9: inventory-only devices never alert offline
@pytest.mark.db
async def test_inventory_only_never_generates_offline_alerts(client, db):
    sw = (await client.post("/api/devices", json={**DLINK, "mac": "00:05:5d:00:00:01"}, headers=H)).json()
    # never scheduled for heartbeat
    due = await heartbeat.schedule_due(db, 100)
    assert sw["id"] not in [d.id for d in due]
    # direct attempts to raise availability alerts are suppressed
    assert await alerting.raise_alert(db, "device_offline", f"device_offline:{sw['id']}", "x", "y", device_id=sw["id"]) is None
    assert await alerting.raise_alert(db, "device_disappeared", "disappeared:x", "x", "y", device_id=sw["id"]) is None
    # many empty scans: no alerts, status stays Inventory Only
    for _ in range(5):
        await scan(db, {})
    await heartbeat.mark_disabled(db)
    await db.commit()
    d = await db.get(Device, sw["id"])
    await db.refresh(d)
    assert d.status == "inventory_only"
    assert not (await db.execute(select(Alert).where(Alert.device_id == sw["id"]))).scalars().all()


@pytest.mark.db
async def test_offline_needs_consecutive_misses_and_last_seen_threshold(db):
    await scan(db, {"192.168.1.80": host("192.168.1.80", "3c:22:fb:00:00:80")})
    cfg = {**CFG, "mark_offline_after_scans": 2, "offline_after_minutes": 30}
    await scan(db, {}, cfg=cfg)
    d = (await db.execute(select(Device).where(Device.ip == "192.168.1.80"))).scalar_one()
    assert d.status == "online" and d.missed_discoveries == 1  # one silent scan is not enough
    await scan(db, {}, cfg=cfg)
    await db.refresh(d)
    assert d.status == "online"  # two misses, but seen less than 30 minutes ago
    d.last_seen = datetime.now(timezone.utc) - timedelta(hours=1)
    rec = (await db.execute(select(IPAddress).where(IPAddress.ip == "192.168.1.80"))).scalar_one()
    rec.last_seen = d.last_seen
    await db.commit()
    await scan(db, {}, cfg=cfg)
    await db.refresh(d)
    await db.refresh(rec)
    assert d.status == "offline" and rec.status == "offline"
    # it comes back
    await scan(db, {"192.168.1.80": host("192.168.1.80", "3c:22:fb:00:00:80")}, cfg=cfg)
    await db.refresh(d)
    assert d.status == "online" and d.missed_discoveries == 0


@pytest.mark.db
async def test_incremental_scan_only_vouches_for_probed_hosts(db):
    await scan(db, {"192.168.1.90": host("192.168.1.90", "3c:22:fb:00:00:90"), "192.168.1.91": host("192.168.1.91", "3c:22:fb:00:00:91")})
    for _ in range(3):
        await scan(db, {}, probed={"192.168.1.90"})
    st = {d.ip: d.status for d in (await db.execute(select(Device))).scalars()}
    assert st == {"192.168.1.90": "offline", "192.168.1.91": "online"}
    for _ in range(3):
        await scan(db, {}, probed=set())  # e.g. a timed-out scan
    assert (await db.execute(select(Device).where(Device.ip == "192.168.1.91"))).scalar_one().status == "online"


# ------------------------------------------------------------------ scheduling, duplicate prevention, diagnostics
@pytest.mark.db
async def test_duplicate_scan_prevention_and_auto_plan(db):
    a = await discovery.create_scan(db, "192.168.1.0/24", ["arp"], None, "u1", mode="incremental")
    b = await discovery.create_scan(db, "192.168.1.128/25", ["arp"], None, "u2")
    assert a.id == b.id
    a.status = "completed"
    a.finished_at = datetime.now(timezone.utc) - timedelta(minutes=30)
    a.created_at = a.finished_at
    await db.flush()
    lan = {"cidr": "192.168.1.0/24", "interface": "eth0", "ip": "192.168.1.5", "gateway": "192.168.1.1", "gateway_on_lan": True,
           "network_mode": "host"}
    plan = await discovery.plan_auto_scan(db, CFG, lan)
    assert plan and plan[0] == "full"  # no full scan has completed yet
    a.mode = "full"
    await db.flush()
    plan = await discovery.plan_auto_scan(db, CFG, lan)
    assert plan and plan[0] == "incremental"
    assert (await db.execute(select(Subnet).where(Subnet.cidr == "192.168.1.0/24"))).scalar_one().auto_detected
    assert await discovery.plan_auto_scan(db, CFG, {**lan, "network_mode": "bridge"}) is None
    await db.rollback()


@pytest.mark.db
async def test_diagnostics_and_scan_now_endpoints(client):
    r = await client.get("/api/discovery/diagnostics", params={"active": "false"})
    assert r.status_code == 200
    rep = r.json()["api"]
    ids = {c["id"] for c in rep["checks"]}
    assert {"network_mode", "lan_interface", "raw_socket", "icmp", "neighbors"} <= ids
    assert rep["status"] in ("ok", "warn", "fail")
    s = (await client.get("/api/discovery/summary")).json()
    assert "health" in s and "unmanaged_switches" in s and "last_discovery" in s
    dash = (await client.get("/api/dashboard")).json()
    assert "discovery" in dash and "inventory_only" in dash["devices"]


# ------------------------------------------------------------------ unit tests (no database)
def test_identity_resolution_rules():
    dev = lambda i, ip, mac, origin="discovery", ident="mac": SimpleNamespace(id=i, ip=ip, mac=mac, origin=origin, identity_source=ident)  # noqa: E731
    a = dev(1, "192.168.1.6", MAC_A)
    r = identity.resolve("192.168.1.13", MAC_A, {MAC_A: a}, {"192.168.1.6": a})
    assert r.action == "ip_changed" and r.device_id == 1 and r.previous_ip == "192.168.1.6"
    assert identity.resolve("192.168.1.6", MAC_A, {MAC_A: a}, {"192.168.1.6": a}).action == "matched"
    b = dev(2, "192.168.1.30", None, ident="ip")
    assert identity.resolve("192.168.1.30", "3c:22:fb:00:00:30", {}, {"192.168.1.30": b}).action == "mac_learned"
    c = dev(3, "192.168.1.31", "3c:22:fb:00:00:31")
    r = identity.resolve("192.168.1.31", "3c:22:fb:00:00:99", {}, {"192.168.1.31": c})
    assert r.action == "reassigned" and r.device_id is None and r.displaced_device_id == 3
    m = dev(4, "192.168.1.32", "3c:22:fb:00:00:32", origin="manual", ident="manual")
    assert identity.resolve("192.168.1.32", "3c:22:fb:00:00:99", {}, {"192.168.1.32": m}).action == "matched"
    assert identity.resolve("192.168.1.33", None, {}, {}).action == "new"
    assert identity.usable_mac("ff:ff:ff:ff:ff:ff") is None and identity.usable_mac("01:00:5e:00:00:01") is None
    assert identity.describe_mac("da:a1:19:00:00:01").randomized and not identity.describe_mac(MAC_A).randomized


def test_capability_rules():
    from app.api.devices import apply_capability_rules

    d = {"ip": None, "management_mode": "unmanaged", "monitor_enabled": True, "snmp_enabled": True, "snmp_credential_id": 3}
    notes = apply_capability_rules(d)
    assert d["inventory_only"] and not d["monitor_enabled"] and not d["snmp_enabled"] and d["snmp_credential_id"] is None
    assert len(notes) >= 2
    d = {"ip": "192.168.1.2", "management_mode": "managed", "monitor_enabled": True, "snmp_enabled": True}
    assert apply_capability_rules(d) == [] and d["monitor_enabled"] and d["snmp_enabled"]


def _dhcp_payload(mac: bytes, hostname: bytes, req_ip: str) -> bytes:
    bootp = struct.pack("!BBBB", 1, 1, 6, 0) + b"\x12\x34\x56\x78" + b"\x00" * 4 + b"\x00" * 16 + mac + b"\x00" * 10 + b"\x00" * 192
    opts = b"\x63\x82\x53\x63" + bytes([53, 1, 3]) + bytes([12, len(hostname)]) + hostname + bytes([50, 4]) + socket.inet_aton(req_ip) \
        + bytes([60, 8]) + b"MSFT 5.0" + b"\xff"
    return bootp + opts


def _frame(payload: bytes, mac: bytes) -> bytes:
    udp = struct.pack("!HHHH", 68, 67, 8 + len(payload), 0) + payload
    iph = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0, socket.inet_aton("0.0.0.0"), socket.inet_aton("255.255.255.255"))
    return b"\xff" * 6 + mac + b"\x08\x00" + iph + udp


def test_parse_dhcp_and_lldp():
    mac = bytes.fromhex("f48c502b41ca")
    o = passive.parse_dhcp(_frame(_dhcp_payload(mac, b"DESKTOP-ESS", "192.168.1.13"), mac))
    assert o["mac"] == MAC_A and o["hostname"] == "DESKTOP-ESS" and o["ip"] == "192.168.1.13"
    assert o["msg_type"] == "request" and o["vendor_class"] == "MSFT 5.0"
    tlv = lambda t, v: struct.pack("!H", (t << 9) | len(v)) + v  # noqa: E731
    lldp = (b"\x01\x80\xc2\x00\x00\x0e" + bytes.fromhex("001122334455") + b"\x88\xcc" + tlv(1, b"\x04" + bytes.fromhex("001122334455"))
            + tlv(2, b"\x05gi1/0/7") + tlv(5, b"core-sw") + tlv(8, bytes([5, 1]) + socket.inet_aton("192.168.1.2") + b"\x02\x00\x00\x00\x01\x00") + tlv(0, b""))
    l = passive.parse_lldp(lldp)
    assert l["chassis_id"] == "00:11:22:33:44:55" and l["port_id"] == "gi1/0/7" and l["system_name"] == "core-sw" and l["mgmt_ip"] == "192.168.1.2"
    assert passive.parse_dhcp(lldp) is None and passive.parse_lldp(b"\x00" * 20) is None


def test_passive_dhcp_listener_with_kernel_filter():
    """The BPF filter accepts a DHCP client datagram on loopback and nothing else. Needs CAP_NET_RAW."""
    import time

    got: list[dict] = []
    lst = passive.PassiveListener("lo", got.append)
    if not lst.start():
        pytest.skip(f"no raw socket permission here: {lst.error}")
    try:
        mac = bytes.fromhex("f48c502b41ca")
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.sendto(b"not dhcp", ("127.0.0.1", 9999))  # filtered out in the kernel
        s.sendto(_dhcp_payload(mac, b"probe-host", "192.168.1.77"), ("127.0.0.1", 67))
        s.close()
        for _ in range(30):
            if got:
                break
            time.sleep(0.1)
    finally:
        lst.stop()
    assert len(got) == 1 and got[0]["hostname"] == "probe-host" and got[0]["mac"] == MAC_A


def test_capabilities_parsing():
    caps = discovery_health.capabilities("Name:\tpython\nCapEff:\t0000000000002000\n")
    assert caps["CAP_NET_RAW"] and not caps["CAP_NET_ADMIN"] and not caps["privileged_like"]
    priv = discovery_health.capabilities("CapEff:\t000001ffffffffff\n")
    assert priv["privileged_like"] and priv["CAP_NET_ADMIN"]


IFACES = [
    {"name": "lo", "type": "loopback", "status": "unknown", "ipv4": [{"address": "127.0.0.1", "prefixlen": 8, "network": "127.0.0.0/8"}], "mac": None},
    {"name": "docker0", "type": "docker", "status": "up", "ipv4": [{"address": "172.17.0.1", "prefixlen": 16, "network": "172.17.0.0/16"}], "mac": "02:42:00:00:00:01"},
    {"name": "br-0123456789ab", "type": "docker", "status": "up", "ipv4": [{"address": "172.18.0.1", "prefixlen": 16, "network": "172.18.0.0/16"}], "mac": "02:42:00:00:00:02"},
    {"name": "enp3s0", "type": "ethernet", "status": "up", "carrier": True, "ipv4": [{"address": "192.168.1.5", "prefixlen": 24, "network": "192.168.1.0/24"}], "mac": "00:e0:4c:00:00:05"},
]


def test_lan_interface_never_a_docker_bridge():
    i, why = netinfo.pick_lan_interface(IFACES, "docker0")
    assert i["name"] == "enp3s0" and "private" in why
    i, why = netinfo.pick_lan_interface(IFACES, "enp3s0")
    assert i["name"] == "enp3s0" and "default route" in why
    assert netinfo.pick_lan_interface(IFACES[:3], None)[0] is None
    assert netinfo.classify_interface("br-0123456789ab", {}) == "docker"
    assert netinfo.classify_interface("virbr0", {"linkinfo": {"info_kind": "bridge"}}) == "container-bridge"
    assert not netinfo.is_lan_interface("docker0", IFACES) and netinfo.is_lan_interface("enp3s0", IFACES)


async def test_lan_context_detects_docker_bridge_mode(monkeypatch):
    async def ip_json(*args):
        if args[:2] == ("-d", "link"):
            return [{"ifname": "lo", "link_type": "loopback"},
                    {"ifname": "eth0", "link_type": "ether", "address": "02:42:ac:12:00:03", "link_netnsid": 0,
                     "linkinfo": {"info_kind": "veth"}}]
        if args[:2] == ("route", "show"):
            return [{"dst": "default", "gateway": "172.18.0.1", "dev": "eth0"}]
        return []

    async def ifaces():
        return [IFACES[0], {"name": "eth0", "type": "virtual", "status": "up", "mac": "02:42:ac:12:00:03",
                            "ipv4": [{"address": "172.18.0.3", "prefixlen": 16, "network": "172.18.0.0/16"}]}]

    monkeypatch.setattr(netinfo, "_ip_json", ip_json)
    monkeypatch.setattr(netinfo, "list_interfaces", ifaces)
    monkeypatch.setattr(netinfo, "container_runtime", lambda: {"in_container": True, "evidence": ["/.dockerenv present"]})
    ctx = await netinfo.lan_context()
    assert ctx["network_mode"] == "bridge" and ctx["interface"] is None and ctx["cidr"] is None
    assert any("network_mode: host" in w for w in ctx["warnings"])
    rep = await discovery_health.run(active=False)
    nm = next(c for c in rep["checks"] if c["id"] == "network_mode")
    assert nm["status"] == "fail" and "network_mode: host" in nm["remedy"]
    assert rep["can_discover_lan"] is False and rep["status"] == "fail"
