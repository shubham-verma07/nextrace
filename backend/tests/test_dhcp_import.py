"""Router DHCP client-list import: parsing (pure) and API behaviour (PostgreSQL)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app.main import app
from app.services.dhcp_import import LeaseParseError, parse_lease_text

NOW = datetime(2026, 12, 3, 10, 0, tzinfo=timezone.utc)
H = {"X-Requested-With": "nextrace"}

# What copying a router's "DHCP client list" table out of a browser typically gives (tab separated)
BROWSER_COPY = """Host Name\tIP Address\tMAC Address\tRemaining Time\tPort
DESKTOP-7Q2\t192.168.1.13\tF4-8C-50-2B-41-CA\t23:41:07\tLAN1
android-5f2a\t192.168.1.21\t9a:11:22:33:44:55\t12:00:00\tSSID1
\t192.168.1.40\t00:1a:2b:3c:4d:5e\t01:00:00\tLAN2
"""


def test_parses_tab_separated_router_table_with_header():
    leases, warnings = parse_lease_text(BROWSER_COPY, NOW)
    by_ip = {lease["ip"]: lease for lease in leases}
    assert set(by_ip) == {"192.168.1.13", "192.168.1.21", "192.168.1.40"}
    assert by_ip["192.168.1.13"]["mac"] == "f4:8c:50:2b:41:ca" and by_ip["192.168.1.13"]["hostname"] == "DESKTOP-7Q2"
    assert by_ip["192.168.1.13"]["expires_at"] == NOW + timedelta(hours=23, minutes=41, seconds=7)
    assert by_ip["192.168.1.40"]["hostname"] is None
    assert (by_ip["192.168.1.13"]["router_interface"], by_ip["192.168.1.13"]["connection_type"]) == ("LAN1", "wired")
    assert by_ip["192.168.1.21"]["connection_type"] == "wireless"
    assert not warnings


def test_parses_headerless_free_text_and_ignores_port_labels():
    text = "1  laptop  192.168.1.50  aa:bb:cc:dd:ee:01  LAN1  10:00:00\nsome heading line\n2 * 192.168.1.51 aabb.ccdd.ee02 SSID1\n"
    leases, warnings = parse_lease_text(text, NOW)
    by_ip = {lease["ip"]: lease for lease in leases}
    assert by_ip["192.168.1.50"]["hostname"] == "laptop" and by_ip["192.168.1.50"]["mac"] == "aa:bb:cc:dd:ee:01"
    assert by_ip["192.168.1.51"]["mac"] == "aa:bb:cc:dd:ee:02"
    assert by_ip["192.168.1.50"]["router_interface"] == "LAN1" and by_ip["192.168.1.51"]["connection_type"] == "wireless"
    assert by_ip["192.168.1.51"]["hostname"] is None


def test_csv_with_header_and_bad_rows():
    text = "ip,mac,hostname,expires\n192.168.1.5,f4:8c:50:2b:41:cb,nas,2026-12-04 10:00:00\nnot-an-ip,zz,bad,\n"
    leases, warnings = parse_lease_text(text, NOW)
    assert len(leases) == 1 and leases[0]["expires_at"] == datetime(2026, 12, 4, 10, 0, tzinfo=timezone.utc)
    assert warnings and "line 3" in warnings[0]


def test_rejects_html_and_empty_tables():
    with pytest.raises(LeaseParseError):
        parse_lease_text("<table><tr><td>192.168.1.5</td></tr></table>", NOW)
    with pytest.raises(LeaseParseError):
        parse_lease_text("nothing useful here\nat all", NOW)


@pytest.mark.db
async def test_import_api_lists_matches_and_never_creates_devices(db):
    from sqlalchemy import select

    from app.api.auth import ensure_admin
    from app.models import Device
    from app.security import limiter

    db.add(Device(name="desk", ip="192.168.1.6", mac="f4:8c:50:2b:41:ca", origin="discovery", discovery_tracked=True, monitor_enabled=False))
    await ensure_admin(db)
    await db.commit()
    limiter._hits.clear()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
        assert (await c.post("/api/auth/login", json={"username": "admin", "password": "Admin-Passw0rd!"}, headers=H)).status_code == 200
        r = await c.post("/api/discovery/dhcp-leases/import", json={"text": BROWSER_COPY, "source": "airtel"}, headers=H)
        assert r.status_code == 200 and r.json()["imported"] == 3 and r.json()["enriched"] == 1
        assert (await c.post("/api/discovery/dhcp-leases/import", json={"text": "<html>", "source": "airtel"}, headers=H)).status_code == 400
        rows = (await c.get("/api/discovery/dhcp-leases")).json()["leases"]
        desk = next(x for x in rows if x["ip"] == "192.168.1.13")
        assert desk["device_name"] == "desk" and desk["ip_differs"] is True and desk["valid"] is True
        # re-import replaces the source's leases
        r = await c.post("/api/discovery/dhcp-leases/import", json={"text": "ip,mac\n192.168.1.99,00:11:22:33:44:55\n", "source": "airtel"}, headers=H)
        assert len((await c.get("/api/discovery/dhcp-leases")).json()["leases"]) == 1
        assert (await c.delete("/api/discovery/dhcp-leases", params={"source": "airtel"}, headers=H)).json()["deleted"] == 1
    devices = (await db.execute(select(Device))).scalars().all()
    assert len(devices) == 1 and devices[0].ip == "192.168.1.6", "a lease must not create or move devices"
    d = devices[0]
    await db.refresh(d)
    # empty fields enriched; status untouched (a lease is not proof of being online)
    assert d.hostname == "DESKTOP-7Q2" and d.connection_type == "wired" and "dhcp" in d.discovery_sources
    assert d.status in (None, "unknown") and d.last_seen is None
