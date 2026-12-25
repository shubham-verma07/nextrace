"""Heartbeat state machine, outages, availability and gap math against PostgreSQL."""
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import func, select

from app.models import Alert, Device, Event, Outage
from app.services.heartbeat import CheckResult, apply_result, availability, find_gaps

pytestmark = pytest.mark.db
T0 = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)


async def _device(db, **kw) -> Device:
    d = Device(name=kw.pop("name", "dev"), ip=kw.pop("ip", "10.0.0.5"), monitor_method="icmp", monitor_interval_s=60,
               failure_threshold=2, recovery_threshold=2, latency_threshold_ms=None, loss_threshold_pct=None, **kw)
    db.add(d)
    await db.flush()
    return d


async def test_outage_needs_threshold_and_recovery_needs_threshold(db):
    d = await _device(db)
    up, down = CheckResult("up", latency_ms=1.0, loss_pct=0), CheckResult("down", loss_pct=100, error="no reply")
    await apply_result(db, d, up, T0)
    assert d.status == "online"
    await apply_result(db, d, down, T0 + timedelta(seconds=60))
    assert d.status == "online", "a single failed check must not mark the device offline"
    await apply_result(db, d, down, T0 + timedelta(seconds=120))
    assert d.status == "offline"
    outage = (await db.execute(select(Outage).where(Outage.device_id == d.id))).scalar_one()
    assert outage.started_at == T0 + timedelta(seconds=60), "outage starts at the first failed check"
    assert outage.ended_at is None
    alert = (await db.execute(select(Alert).where(Alert.dedup_key == f"device_offline:{d.id}"))).scalar_one()
    assert alert.status == "active"

    await apply_result(db, d, up, T0 + timedelta(seconds=180))
    assert d.status == "offline", "recovery needs recovery_threshold successes"
    await apply_result(db, d, up, T0 + timedelta(seconds=240))
    assert d.status == "online"
    await db.refresh(outage)
    assert outage.ended_at == T0 + timedelta(seconds=180), "outage ends at the first successful check"
    await db.refresh(alert)
    assert alert.status == "resolved"
    types = {e.type for e in (await db.execute(select(Event).where(Event.device_id == d.id))).scalars()}
    assert {"device_offline", "device_recovered"} <= types


async def test_monitoring_errors_do_not_change_device_state(db):
    d = await _device(db)
    await apply_result(db, d, CheckResult("up", latency_ms=2.0, loss_pct=0), T0)
    for i in range(1, 6):
        await apply_result(db, d, CheckResult("error", error="ping binary missing"), T0 + timedelta(seconds=60 * i))
    assert d.status == "online"
    assert d.consecutive_failures == 0
    assert (await db.execute(select(func.count()).select_from(Outage))).scalar() == 0
    av = await availability(db, d, T0 - timedelta(minutes=1), T0 + timedelta(minutes=10))
    assert av["samples"] == {"up": 1, "down": 0, "error": 5, "valid": 1}
    assert av["availability_pct"] == 100.0, "error samples are excluded from availability"


async def test_never_seen_device_goes_offline_without_outage(db):
    d = await _device(db)
    for i in range(3):
        await apply_result(db, d, CheckResult("down", loss_pct=100), T0 + timedelta(seconds=60 * i))
    assert d.status == "offline"
    assert (await db.execute(select(func.count()).select_from(Outage))).scalar() == 0


async def test_availability_and_gaps(db):
    d = await _device(db)
    ts = T0
    for r in ["up"] * 8 + ["down"] * 2:
        await apply_result(db, d, CheckResult(r, latency_ms=1.0 if r == "up" else None, loss_pct=0 if r == "up" else 100), ts)
        ts += timedelta(seconds=60)
    # 20 minute pause in monitoring (worker stopped) followed by more successes
    ts += timedelta(minutes=20)
    await apply_result(db, d, CheckResult("up", latency_ms=1.0, loss_pct=0), ts)
    await db.flush()
    av = await availability(db, d, T0 - timedelta(minutes=1), ts + timedelta(minutes=1))
    assert av["samples"]["valid"] == 11
    assert av["availability_pct"] == round(100 * 9 / 11, 3)
    gaps = await find_gaps(db, d, T0 - timedelta(minutes=1), ts + timedelta(minutes=1), 2.5)
    assert len(gaps) == 1 and gaps[0]["duration_s"] == pytest.approx(21 * 60)


async def test_gateway_outage_raises_gateway_alert(db):
    d = await _device(db, name="gw", is_gateway=True)
    await apply_result(db, d, CheckResult("up", latency_ms=1.0, loss_pct=0), T0)
    for i in (1, 2):
        await apply_result(db, d, CheckResult("down", loss_pct=100), T0 + timedelta(seconds=60 * i))
    keys = {a.dedup_key for a in (await db.execute(select(Alert))).scalars()}
    assert f"gateway:{d.id}" in keys
