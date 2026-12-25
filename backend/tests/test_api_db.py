"""API smoke tests: authentication, CSRF, RBAC, secret handling and input validation."""
import httpx
import pytest

from app.main import app

pytestmark = pytest.mark.db
H = {"X-Requested-With": "nextrace"}


@pytest.fixture
async def client(db):
    from app.api.auth import ensure_admin

    await ensure_admin(db)
    await db.commit()
    from app.security import limiter
    limiter._hits.clear()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
        yield c


async def login(c, user="admin", pw="Admin-Passw0rd!"):
    r = await c.post("/api/auth/login", json={"username": user, "password": pw}, headers=H)
    assert r.status_code == 200, r.text
    return r


async def test_requires_authentication(client):
    for path in ["/api/devices", "/api/ipam/subnets", "/api/system/overview", "/api/alerts", "/api/settings"]:
        assert (await client.get(path)).status_code == 401


async def test_login_cookie_flags_and_bad_password(client):
    r = await client.post("/api/auth/login", json={"username": "admin", "password": "nope"}, headers=H)
    assert r.status_code == 401
    r = await login(client)
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    assert (await client.get("/api/auth/me")).json()["username"] == "admin"


async def test_csrf_header_required_for_cookie_mutations(client):
    await login(client)
    r = await client.post("/api/ipam/subnets", json={"name": "lab", "cidr": "192.168.50.0/24"})
    assert r.status_code == 403
    r = await client.post("/api/ipam/subnets", json={"name": "lab", "cidr": "192.168.50.0/24"}, headers=H)
    assert r.status_code in (200, 201), r.text


async def test_viewer_cannot_mutate(client):
    await login(client)
    r = await client.post("/api/users", json={"username": "view1", "password": "Viewer-Passw0rd1", "role": "viewer"}, headers=H)
    assert r.status_code in (200, 201), r.text
    await client.post("/api/auth/logout", headers=H)
    await login(client, "view1", "Viewer-Passw0rd1")
    assert (await client.get("/api/devices")).status_code == 200
    assert (await client.post("/api/ipam/subnets", json={"name": "x", "cidr": "10.9.0.0/24"}, headers=H)).status_code == 403
    assert (await client.post("/api/diagnostics/ip-conflict", json={"ip": "10.9.0.1"}, headers=H)).status_code == 403
    assert (await client.put("/api/settings/discovery", json={"allow_public": True}, headers=H)).status_code == 403
    assert (await client.get("/api/system/processes")).status_code == 403
    assert (await client.get("/api/snmp/credentials")).status_code in (200, 403)


async def test_snmp_secrets_never_returned(client):
    await login(client)
    r = await client.post("/api/snmp/credentials", headers=H, json={
        "name": "core", "version": "3", "username": "mon", "auth_protocol": "SHA256", "auth_key": "authpass-12345",
        "priv_protocol": "AES", "priv_key": "privpass-12345"})
    assert r.status_code in (200, 201), r.text
    for body in (r.text, (await client.get("/api/snmp/credentials")).text):
        assert "authpass-12345" not in body and "privpass-12345" not in body
    r = await client.post("/api/snmp/credentials", headers=H, json={"name": "v2", "version": "2c", "community": "s3cr3t-comm"})
    assert "s3cr3t-comm" not in r.text and "s3cr3t-comm" not in (await client.get("/api/snmp/credentials")).text
    audit = (await client.get("/api/users/audit")).text
    assert "authpass-12345" not in audit and "s3cr3t-comm" not in audit


@pytest.mark.parametrize("target", ["127.0.0.1; cat /etc/passwd", "$(id)", "-f 10.0.0.1", "10.0.0.1|ls"])
async def test_diagnostics_reject_injection(client, target):
    await login(client)
    r = await client.post("/api/diagnostics/ping", json={"target": target, "count": 1}, headers=H)
    assert r.status_code in (400, 422), r.text


async def test_discovery_rejects_public_ranges_by_default(client):
    await login(client)
    r = await client.post("/api/discovery/scans", json={"cidr": "8.8.8.0/24"}, headers=H)
    assert r.status_code == 400 and "private" in r.text.lower()


async def test_settings_validation(client):
    await login(client)
    assert (await client.put("/api/settings/monitoring", json={"min_heartbeat_interval_s": 1}, headers=H)).status_code == 400
    assert (await client.put("/api/settings/monitoring", json={"bogus": 1}, headers=H)).status_code == 400
    r = await client.put("/api/settings/retention", json={"raw_days": 14}, headers=H)
    assert r.status_code == 200 and r.json()["raw_days"] == 14


async def test_device_minimum_interval_enforced(client):
    await login(client)
    r = await client.post("/api/devices", json={"name": "fast", "ip": "10.20.0.5", "monitor_interval_s": 2}, headers=H)
    assert r.status_code == 400


async def test_subnet_calculator_endpoint(client):
    await login(client)
    r = await client.get("/api/diagnostics/subnet", params={"cidr": "172.16.5.4/20"})
    assert r.status_code == 200 and r.json()["network_address"] == "172.16.0.0"
