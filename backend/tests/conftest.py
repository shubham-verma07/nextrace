"""Test configuration.

Pure unit tests need nothing. Tests marked ``db`` need a PostgreSQL database; they use
NEXTRACE_TEST_DATABASE_URL (default: a ``nextrace_test`` database on 127.0.0.1:5432) and are
skipped when it is unreachable. The schema is created from the models and dropped afterwards.
"""
from __future__ import annotations

import os

TEST_DB = os.getenv("NEXTRACE_TEST_DATABASE_URL", "postgresql+asyncpg://nextrace:nextrace@127.0.0.1:5432/nextrace_test")
os.environ["NEXTRACE_DATABASE_URL"] = TEST_DB
os.environ["NEXTRACE_SECRET_KEY"] = "test-secret-key-0123456789-abcdefghijklmnopqrstuvwxyz"
os.environ["NEXTRACE_ADMIN_USER"] = "admin"
os.environ["NEXTRACE_ADMIN_PASSWORD"] = "Admin-Passw0rd!"
os.environ["NEXTRACE_DOCKER_ENABLED"] = "false"

import pytest  # noqa: E402
import pytest_asyncio  # noqa: E402
from sqlalchemy import text  # noqa: E402


def _db_available() -> bool:
    import psycopg2

    url = TEST_DB.replace("postgresql+asyncpg://", "postgresql://")
    try:
        psycopg2.connect(url, connect_timeout=3).close()
        return True
    except psycopg2.OperationalError:
        return False


DB_OK = _db_available()


def pytest_collection_modifyitems(config, items):
    if DB_OK:
        return
    skip = pytest.mark.skip(reason=f"test database not reachable ({TEST_DB.split('@')[-1]})")
    for item in items:
        if "db" in item.keywords:
            item.add_marker(skip)


def pytest_configure(config):
    config.addinivalue_line("markers", "db: needs the PostgreSQL test database")


@pytest_asyncio.fixture(scope="session")
async def engine():
    from app.db import Base, get_engine
    from app import models  # noqa: F401  (register tables)

    eng = get_engine()
    async with eng.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
    yield eng
    async with eng.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
    await eng.dispose()


@pytest_asyncio.fixture
async def db(engine):
    from app.db import sessionmaker
    from app.services import alerting

    async with sessionmaker()() as s:
        await alerting.ensure_default_rules(s)
        await s.commit()
        alerting.invalidate_rule_cache()
        yield s
        await s.rollback()
    # clean mutable tables between tests
    async with engine.begin() as conn:
        tables = ["notification_deliveries", "alerts", "events", "outages", "heartbeat_samples", "device_history",
                  "devices", "ip_history", "ip_conflicts", "ip_addresses", "subnets", "audit_log", "user_sessions",
                  "users", "snmp_credentials", "diagnostic_runs", "notification_channels", "settings",
                  "discovery_scans", "discovered_hosts", "device_links", "passive_observations", "topology_links",
                  "endpoint_agents", "endpoint_enrollment_tokens", "endpoint_interfaces", "endpoint_traffic_samples", "endpoint_category_samples",
                  "endpoint_app_traffic", "endpoint_usage_rollups", "endpoint_app_rollups", "endpoint_rollup_dirty", "endpoint_ingest_batches",
                  "endpoint_agent_events", "dhcp_leases"]
        await conn.execute(text("TRUNCATE " + ", ".join(tables) + " RESTART IDENTITY CASCADE"))
