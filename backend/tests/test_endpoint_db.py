"""Endpoint agent protocol, identity matching, idempotent ingestion and rollups (PostgreSQL test database)."""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import select, text

from app.main import app

pytestmark = pytest.mark.db
H = {"X-Requested-With": "nextrace"}


@pytest.fixture
async def admin(db):
    from app.api.auth import ensure_admin
    from app.security import limiter

    await ensure_admin(db)
    await db.commit()
    limiter._hits.clear()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
        assert (await c.post("/api/auth/login", json={"username": "admin", "password": "Admin-Passw0rd!"}, headers=H)).status_code == 200
        yield c


@pytest.fixture
async def anon(db):
    # ASGITransport reports client 127.0.0.1, which the HTTPS guard treats as local
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=("127.0.0.1", 5555)), base_url="http://test") as c:
        yield c


async def make_token(admin, **kw) -> str:
    r = await admin.post("/api/agents/tokens", json={"label": "test", **kw}, headers=H)
    assert r.status_code == 200, r.text
    return r.json()["token"]


def inventory(ip="192.168.1.50", mac="f4:8c:50:2b:41:ca", host="pc-01"):
    return {"hostname": host, "primary_ip": ip, "os_name": "Ubuntu", "os_version": "24.04",
            "interfaces": [
                {"name": "enp0s31f6", "mac": mac, "if_type": "ethernet", "counted": True, "state": "up", "is_default_route": True, "addresses": [f"{ip}/24"], "speed_mbps": 1000},
                {"name": "lo", "if_type": "loopback", "counted": False, "state": "up"},
                {"name": "wg0", "if_type": "vpn", "counted": False, "state": "up"},
                {"name": "docker0", "mac": "02:42:ac:11:00:01", "if_type": "virtual", "counted": False, "state": "up"},
            ],
            "routes": [{"dst": "0.0.0.0/0", "gw": "192.168.1.1", "dev": "enp0s31f6"}]}


async def enroll(anon, token, agent_uuid=None, **inv):
    agent_uuid = agent_uuid or str(uuid.uuid4())
    r = await anon.post("/api/agent/v1/enroll", json={"token": token, "agent_uuid": agent_uuid, "hostname": inv.get("host", "pc-01"), "platform": "linux",
                                                      "os_name": "Ubuntu", "os_version": "24.04", "arch": "amd64", "agent_version": "1.0.0",
                                                      "inventory": inventory(**inv)})
    return agent_uuid, r


def auth(agent_uuid, cred):
    return {"X-NexTrace-Agent": agent_uuid, "Authorization": f"Bearer {cred}"}


def sample(ts: datetime, rx=1_000_000, tx=250_000, iv=5.0, apps=True):
    s = {"ts": ts.isoformat(), "interval_s": iv,
         "interfaces": [{"name": "enp0s31f6", "rx_bytes": rx, "tx_bytes": tx, "rx_packets": 900, "tx_packets": 400, "counted": True},
                        {"name": "wg0", "rx_bytes": 100_000, "tx_bytes": 50_000, "counted": False},
                        {"name": "lo", "rx_bytes": 99_999_999, "tx_bytes": 99_999_999, "counted": False}],
         "categories": [{"category": "internet", "rx_bytes": rx // 2, "tx_bytes": tx // 2}, {"category": "lan", "rx_bytes": rx // 4, "tx_bytes": tx // 4},
                        {"category": "vpn", "rx_bytes": 100_000, "tx_bytes": 50_000},
                        {"category": "unclassified", "rx_bytes": rx - rx // 2 - rx // 4 - 100_000, "tx_bytes": tx - tx // 2 - tx // 4 - 50_000}]}
    if apps:
        s["apps"] = [{"app_name": "firefox", "exe_path": "/usr/lib/firefox/firefox", "pid": 4242, "proc_start": 1700000000000, "protocol": "tcp",
                      "category": "internet", "rx_bytes": rx // 2, "tx_bytes": tx // 2, "connections": 3, "top_remote": "93.184.216.34:443",
                      "source": "sock_diag", "confidence": "high"},
                     {"app_name": "(unattributed)", "protocol": "other", "category": "unclassified", "rx_bytes": 1000, "tx_bytes": 10,
                      "source": "unattributed", "confidence": "none"}]
    return s


async def test_enrollment_token_is_single_use_and_secret_not_stored(admin, anon, db):
    token = await make_token(admin)
    u1, r = await enroll(anon, token)
    assert r.status_code == 200, r.text
    cred = r.json()["credential"]
    assert cred.startswith("ntag_") and "config" in r.json()
    _, r2 = await enroll(anon, token)
    assert r2.status_code == 401 and "used" in r2.json()["detail"]
    rows = (await db.execute(text("SELECT token_hash, credential_hash FROM endpoint_enrollment_tokens, endpoint_agents"))).all()
    assert token not in str(rows) and cred not in str(rows)
    toks = (await admin.get("/api/agents/tokens")).json()
    assert toks[0]["state"] == "used" and "token" not in toks[0] and "token_hash" not in toks[0]


async def test_expired_and_revoked_tokens_are_refused(admin, anon, db):
    token = await make_token(admin)
    tid = (await admin.get("/api/agents/tokens")).json()[0]["id"]
    assert (await admin.delete(f"/api/agents/tokens/{tid}", headers=H)).status_code == 200
    _, r = await enroll(anon, token)
    assert r.status_code == 401 and "revoked" in r.json()["detail"]
    token2 = await make_token(admin)
    await db.execute(text("UPDATE endpoint_enrollment_tokens SET expires_at = now() - interval '1 minute' WHERE revoked_at IS NULL"))
    await db.commit()
    _, r = await enroll(anon, token2)
    assert r.status_code == 401 and "expired" in r.json()["detail"]


async def test_https_is_required_from_non_loopback_clients(admin, db):
    token = await make_token(admin)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=("192.168.1.50", 5555)), base_url="http://test") as remote:
        _, r = await enroll(remote, token)
        assert r.status_code == 403 and "HTTPS" in r.json()["detail"]
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=("192.168.1.50", 5555)), base_url="https://test") as remote:
        _, r = await enroll(remote, token)
        assert r.status_code == 200


async def test_heartbeat_auth_revocation_and_rotation(admin, anon, db):
    token = await make_token(admin)
    u, r = await enroll(anon, token)
    cred = r.json()["credential"]
    assert (await anon.post("/api/agent/v1/heartbeat", json={}, headers=auth(u, "ntag_wrong"))).status_code == 401
    hb = await anon.post("/api/agent/v1/heartbeat", json={"config_hash": r.json()["config_hash"], "health": {"buffer_batches": 0}}, headers=auth(u, cred))
    assert hb.status_code == 200 and "config" not in hb.json()  # unchanged config is not resent
    # rotation: new credential works, old one works during the grace period only
    agent_id = (await admin.get("/api/agents")).json()[0]["id"]
    await admin.post(f"/api/agents/{agent_id}/rotate", headers=H)
    hb = await anon.post("/api/agent/v1/heartbeat", json={}, headers=auth(u, cred))
    assert hb.json().get("rotate_credential") is True
    new = (await anon.post("/api/agent/v1/rotate", headers=auth(u, cred))).json()["credential"]
    assert (await anon.post("/api/agent/v1/heartbeat", json={}, headers=auth(u, new))).status_code == 200
    assert (await anon.post("/api/agent/v1/heartbeat", json={}, headers=auth(u, cred))).status_code == 200  # grace
    await db.execute(text("UPDATE endpoint_agents SET prev_credential_until = now() - interval '1 second'"))
    await db.commit()
    assert (await anon.post("/api/agent/v1/heartbeat", json={}, headers=auth(u, cred))).status_code == 401
    # revocation is final for that credential
    assert (await admin.post(f"/api/agents/{agent_id}/revoke", json={"reason": "laptop retired"}, headers=H)).status_code == 200
    r = await anon.post("/api/agent/v1/heartbeat", json={}, headers=auth(u, new))
    assert r.status_code == 403 and r.json()["revoked"] is True
    kinds = [e["kind"] for e in (await admin.get(f"/api/agents/{agent_id}/events")).json()]
    assert {"enrolled", "credential_rotated", "revoked", "rotation_requested"} <= set(kinds)


async def test_identity_links_existing_discovered_device_by_mac_and_records_ip_change(admin, anon, db):
    from app.models import Device, EndpointAgent, IPHistory

    # discovery already knows the MAC from the issue report: f4:8c:50:2b:41:ca at 192.168.1.6
    db.add(Device(name="192.168.1.6", ip="192.168.1.6", mac="f4:8c:50:2b:41:ca", origin="discovery", identity_source="mac", discovery_tracked=True,
                  monitor_enabled=False))
    await db.commit()
    token = await make_token(admin, max_uses=2)
    u, r = await enroll(anon, token, ip="192.168.1.13")
    assert r.status_code == 200
    devices = (await db.execute(select(Device))).scalars().all()
    assert len(devices) == 1, "the agent must not create a duplicate device"
    d = devices[0]
    await db.refresh(d)
    assert d.ip == "192.168.1.13" and d.hostname == "pc-01" and "agent" in d.discovery_sources
    hist = (await db.execute(select(IPHistory).where(IPHistory.change == "ip_changed"))).scalars().all()
    assert hist and hist[0].old_value == "192.168.1.6" and hist[0].source == "agent"
    agent = (await db.execute(select(EndpointAgent))).scalar_one()
    assert agent.device_id == d.id and agent.primary_mac == "f4:8c:50:2b:41:ca"
    # a second agent (cloned image) claiming the same MAC is not linked silently
    u2, r2 = await enroll(anon, token, host="pc-clone")
    assert r2.status_code == 200
    a2 = (await db.execute(select(EndpointAgent).where(EndpointAgent.uuid == u2))).scalar_one()
    assert a2.device_id is None
    assert len((await db.execute(select(Device))).scalars().all()) == 1


async def test_randomized_mac_is_not_used_for_identity(admin, anon, db):
    from app.models import Device, EndpointAgent

    db.add(Device(name="phone", ip="192.168.1.77", mac="da:a1:19:00:00:01", origin="discovery", discovery_tracked=True, monitor_enabled=False))
    await db.commit()
    token = await make_token(admin)
    await enroll(anon, token, mac="da:a1:19:00:00:01", ip="192.168.1.88", host="laptop")
    agent = (await db.execute(select(EndpointAgent))).scalar_one()
    assert agent.primary_mac is None
    assert len((await db.execute(select(Device))).scalars().all()) == 2


async def test_telemetry_is_idempotent_and_rolls_up(admin, anon, db):
    from app.services import endpoint

    token = await make_token(admin)
    u, r = await enroll(anon, token)
    cred = r.json()["credential"]
    now = datetime.now(timezone.utc).replace(microsecond=0)
    batch = {"batch_id": "batch-0001", "samples": [sample(now - timedelta(seconds=5 * i)) for i in range(6)]}
    r1 = await anon.post("/api/agent/v1/telemetry", json=batch, headers=auth(u, cred))
    assert r1.status_code == 200 and r1.json()["accepted"] == 6
    r2 = await anon.post("/api/agent/v1/telemetry", json=batch, headers=auth(u, cred))
    assert r2.json()["duplicate"] is True
    # the same samples under a new batch id are still not double counted (row keys)
    r3 = await anon.post("/api/agent/v1/telemetry", json={**batch, "batch_id": "batch-0002"}, headers=auth(u, cred))
    assert r3.status_code == 200
    n = (await db.execute(text("SELECT count(*) FROM endpoint_traffic_samples"))).scalar()
    assert n == 18  # 6 samples x 3 interfaces
    # too old / future samples are rejected
    r4 = await anon.post("/api/agent/v1/telemetry", json={"batch_id": "batch-0003", "samples": [sample(now + timedelta(hours=1)), sample(now - timedelta(days=30))]},
                         headers=auth(u, cred))
    assert r4.json()["rejected"] == 2

    assert await endpoint.rollup(db) == 1
    tot = (await db.execute(text("SELECT sum(rx_bytes), sum(tx_bytes) FROM endpoint_usage_rollups WHERE granularity='1m' AND scope='total'"))).one()
    assert tot == (6_000_000, 1_500_000), "loopback and VPN tunnel interfaces must not be added to the total"
    for g in ("5m", "1h", "1d"):
        assert (await db.execute(text(f"SELECT sum(rx_bytes) FROM endpoint_usage_rollups WHERE granularity='{g}' AND scope='total'"))).scalar() == 6_000_000
    cats = dict((await db.execute(text("SELECT scope, sum(rx_bytes) FROM endpoint_usage_rollups WHERE granularity='1m' AND scope <> 'total' GROUP BY 1"))).all())
    assert sum(cats.values()) == 6_000_000, "categories reconcile with the counted total"
    # running the rollup again changes nothing (replace semantics)
    await endpoint.rollup(db)
    assert (await db.execute(text("SELECT sum(rx_bytes) FROM endpoint_usage_rollups WHERE granularity='1h' AND scope='total'"))).scalar() == 6_000_000

    ov = (await admin.get("/api/endpoint-traffic/overview")).json()
    assert ov["today"]["total"]["rx_bytes"] == 6_000_000 and ov["agents"]["enrolled"] == 1
    assert ov["current"]["rx_bps"] == pytest.approx(1_000_000 * 8 / 5)
    devs = (await admin.get("/api/endpoint-traffic/devices", params={"range": "1h"})).json()
    assert devs[0]["internet"]["rx_bytes"] == 3_000_000 and devs[0]["top_apps"][0]["app"] == "firefox"
    apps = (await admin.get("/api/endpoint-traffic/applications", params={"range": "1h"})).json()["rows"]
    names = {a["app"]: a for a in apps}
    assert names["firefox"]["exe_path"] == "/usr/lib/firefox/firefox" and names["(unattributed)"]["unattributed"]
    series = (await admin.get(f"/api/endpoint-traffic/devices/{devs[0]['agent_id']}/series", params={"range": "1h"})).json()
    assert series["granularity"] == "1m" and series["series"]["total"]
    csv = await admin.get("/api/endpoint-traffic/report.csv", params={"kind": "devices", "range": "24h"})
    assert csv.status_code == 200 and "internet_rx" in csv.text
    daily = (await admin.get("/api/endpoint-traffic/usage", params={"period": "daily"})).json()
    assert daily["rows"][0]["total"]["rx_bytes"] == 6_000_000


async def test_late_buffered_data_updates_old_buckets(admin, anon, db):
    from app.services import endpoint

    token = await make_token(admin)
    u, r = await enroll(anon, token)
    cred = r.json()["credential"]
    now = datetime.now(timezone.utc).replace(microsecond=0)
    await anon.post("/api/agent/v1/telemetry", json={"batch_id": "now-00001", "samples": [sample(now)]}, headers=auth(u, cred))
    await endpoint.rollup(db)
    old = now - timedelta(hours=5)
    await anon.post("/api/agent/v1/telemetry", json={"batch_id": "late-00001", "samples": [sample(old)]}, headers=auth(u, cred))
    await endpoint.rollup(db)
    assert (await db.execute(text("SELECT sum(rx_bytes) FROM endpoint_usage_rollups WHERE granularity='1m' AND scope='total'"))).scalar() == 2_000_000
    assert (await db.execute(text("SELECT sum(rx_bytes) FROM endpoint_usage_rollups WHERE granularity='1h' AND scope='total'"))).scalar() == 2_000_000


async def test_offline_agent_marks_linked_device_offline(admin, anon, db):
    from app.models import Device
    from app.services import endpoint

    token = await make_token(admin)
    u, r = await enroll(anon, token)
    await anon.post("/api/agent/v1/heartbeat", json={}, headers=auth(u, r.json()["credential"]))
    dev = (await db.execute(select(Device))).scalar_one()
    await db.refresh(dev)
    assert dev.status == "online"
    await db.execute(text("UPDATE endpoint_agents SET last_heartbeat = now() - interval '1 hour'"))
    await db.execute(text("UPDATE devices SET last_seen = now() - interval '1 hour'"))
    await db.commit()
    from app.db import sessionmaker

    async with sessionmaker()() as fresh:  # the worker uses a fresh session per job
        assert await endpoint.mark_offline(fresh) == 1
        await fresh.commit()
    await db.refresh(dev)
    assert dev.status == "offline"
    summary = (await admin.get("/api/agents/summary")).json()
    assert summary["offline"] == 1 and summary["linux"] == 1


async def test_agent_config_override_and_validation(admin, anon, db):
    token = await make_token(admin)
    u, r = await enroll(anon, token)
    cred = r.json()["credential"]
    aid = (await admin.get("/api/agents")).json()[0]["id"]
    bad = await admin.patch(f"/api/agents/{aid}", json={"config_override": {"interface_interval_s": 1}}, headers=H)
    assert bad.status_code == 400
    ok = await admin.patch(f"/api/agents/{aid}", json={"config_override": {"interface_interval_s": 10}}, headers=H)
    assert ok.status_code == 200
    hb = (await anon.post("/api/agent/v1/heartbeat", json={"config_hash": r.json()["config_hash"]}, headers=auth(u, cred))).json()
    assert hb["config"]["interface_interval_s"] == 10
    detail = (await admin.get(f"/api/agents/{aid}")).json()
    assert {i["name"] for i in detail["interfaces"]} == {"enp0s31f6", "lo", "wg0", "docker0"}
    assert detail["inventory"]["boundary"]["counted"] == ["enp0s31f6"]
    assert "credential_hash" not in detail


async def test_reenrollment_on_same_machine_reuses_device(admin, anon, db):
    from app.models import Device, EndpointAgent

    token = await make_token(admin, max_uses=2)
    # randomized MAC, so the MAC cannot match: only the machine id ties the reinstall to the old record
    body = lambda u: {"token": token, "agent_uuid": u, "hostname": "vm", "platform": "linux", "machine_id_hash": "ab" * 32, "agent_version": "1.0.0",
                      "inventory": inventory(mac="02:fc:00:00:00:01", ip="192.168.1.60", host="vm")}
    u1 = str(uuid.uuid4())
    assert (await anon.post("/api/agent/v1/enroll", json=body(u1))).status_code == 200
    a1 = (await db.execute(select(EndpointAgent).where(EndpointAgent.uuid == u1))).scalar_one()
    assert a1.device_id is not None
    assert (await admin.post(f"/api/agents/{a1.id}/revoke", json={}, headers=H)).status_code == 200
    u2 = str(uuid.uuid4())
    assert (await anon.post("/api/agent/v1/enroll", json=body(u2))).status_code == 200
    a2 = (await db.execute(select(EndpointAgent).where(EndpointAgent.uuid == u2))).scalar_one()
    assert a2.device_id == a1.device_id
    assert len((await db.execute(select(Device))).scalars().all()) == 1


async def test_inventory_agent_column_and_filters(admin, anon, db):
    from app.models import Device

    db.add(Device(name="sw1", device_type="switch", management_mode="unmanaged", inventory_only=True, monitor_enabled=False))
    await db.commit()
    token = await make_token(admin)
    u, r = await enroll(anon, token)
    await anon.post("/api/agent/v1/heartbeat", json={}, headers=auth(u, r.json()["credential"]))
    items = (await admin.get("/api/devices", params={"category": "agent"})).json()["items"]
    assert len(items) == 1 and items[0]["agent"]["state"] == "online"
    managed = {d["name"] for d in (await admin.get("/api/devices", params={"category": "managed"})).json()["items"]}
    assert "sw1" not in managed and "pc-01" in managed
    cats = (await admin.get("/api/devices/facets")).json()["categories"]
    assert cats["agent"] == 1 and cats["inventory_only"] == 1


async def test_enroll_rate_limit_counts_failures_only(admin, anon, db):
    from app.security import limiter

    limiter._hits.clear()
    token = await make_token(admin, max_uses=25)
    for i in range(25):  # a bulk rollout from one address is not throttled
        _, r = await enroll(anon, token, ip=f"192.168.1.{100 + i}", mac=f"f4:8c:50:00:00:{i:02x}", host=f"pc-{i}")
        assert r.status_code == 200, (i, r.text)
    codes = [(await anon.post("/api/agent/v1/enroll", json={"token": "ntenr_wrong", "agent_uuid": str(uuid.uuid4()), "hostname": "x",
                                                             "platform": "linux"})).status_code for _ in range(22)]
    assert codes[:20] == [401] * 20 and codes[20:] == [429, 429]
