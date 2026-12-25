"""Flow collector through the worker job, the database and the API (needs the PostgreSQL test database)."""
from __future__ import annotations

import asyncio
import socket

import httpx
import pytest
from sqlalchemy import text

from app.main import app
from app.services import flowtest

pytestmark = pytest.mark.db
H = {"X-Requested-With": "nextrace"}


def free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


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


async def test_end_to_end_enable_receive_and_status(client, engine):
    from app.worker.main import Worker

    async with engine.begin() as conn:
        await conn.execute(text("TRUNCATE flow_minutes, flow_exporters RESTART IDENTITY CASCADE"))
    nf, sf = free_udp_port(), free_udp_port()
    st = (await client.get("/api/flows/status")).json()
    assert st["health"] == "disabled"

    r = await client.put("/api/settings/flows", json={"enabled": True, "bind_address": "127.0.0.1", "netflow_port": nf, "sflow_port": sf}, headers=H)
    assert r.status_code == 200, r.text
    w = Worker()
    try:
        await w.flows_job()
        st = (await client.get("/api/flows/status")).json()
        assert st["health"] == "waiting_for_exporters", st
        assert st["runtime"]["last_error"] is None

        flowtest.send("127.0.0.1", nf, flowtest.netflow_v5())
        flowtest.send("127.0.0.1", sf, flowtest.sflow_v5(rate=100, frame_len=500))
        for _ in range(200):
            if w.flows.packets_total >= 2:
                break
            await asyncio.sleep(0.01)
        await w.flows_job()
        st = (await client.get("/api/flows/status")).json()
        assert st["health"] == "receiving"
        assert st["runtime"]["packets_total"] == 2
        assert {e["address"] for e in st["exporters"]} == {"127.0.0.1", "198.51.100.1"}
        top = (await client.get("/api/flows/top", params={"by": "src", "range": "1h"})).json()
        assert sum(t["bytes"] for t in top) == 15000 + 500 * 100
    finally:
        await w.flows.stop()


async def test_settings_reject_unassigned_bind_address_and_shared_port(client):
    r = await client.put("/api/settings/flows", json={"bind_address": "192.0.2.77"}, headers=H)
    assert r.status_code == 400 and "0.0.0.0" in r.json()["detail"]
    r = await client.put("/api/settings/flows", json={"netflow_port": 6343}, headers=H)
    assert r.status_code == 400
    r = await client.put("/api/settings/flows", json={"bind_address": "0.0.0.0"}, headers=H)
    assert r.status_code == 200


async def test_stale_runtime_reports_worker_not_reporting(client, db):
    from app.models import Setting

    db.add(Setting(key="flows", value={"enabled": True}))
    db.add(Setting(key="_flows_runtime", value={"health": "receiving", "enabled": True, "updated_at": "2020-01-01T00:00:00+00:00"}))
    await db.commit()
    st = (await client.get("/api/flows/status")).json()
    assert st["health"] == "worker_not_reporting"
