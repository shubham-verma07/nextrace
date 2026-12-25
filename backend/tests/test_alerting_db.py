"""Alert de-duplication, cooldown and notification queueing."""
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import func, select

from app.models import Alert, AlertRule, NotificationChannel, NotificationDelivery
from app.security import encrypt_json
from app.services import alerting

pytestmark = pytest.mark.db


async def _channel(db):
    c = NotificationChannel(name="hook", type="webhook", enabled=True, min_severity="info", config_enc=encrypt_json({"url": "http://127.0.0.1:9/x"}))
    db.add(c)
    await db.flush()
    return c


async def test_dedup_updates_open_alert(db):
    await _channel(db)
    a1 = await alerting.raise_alert(db, "device_offline", "device_offline:1", "x down", "msg 1")
    a2 = await alerting.raise_alert(db, "device_offline", "device_offline:1", "x down", "msg 2")
    assert a1.id == a2.id and a2.occurrences == 2 and a2.message == "msg 2"
    assert (await db.execute(select(func.count()).select_from(Alert))).scalar() == 1
    # one notification for the trigger, none for the repeat
    assert (await db.execute(select(func.count()).select_from(NotificationDelivery))).scalar() == 1


async def test_cooldown_reopens_without_renotifying(db):
    await _channel(db)
    a = await alerting.raise_alert(db, "device_offline", "device_offline:2", "y down", "m")
    await alerting.resolve_alert(db, "device_offline:2")
    sent_before = (await db.execute(select(func.count()).select_from(NotificationDelivery).where(NotificationDelivery.kind == "trigger"))).scalar()
    b = await alerting.raise_alert(db, "device_offline", "device_offline:2", "y down", "m again")
    assert b.id == a.id and b.status == "active" and b.occurrences == 2
    sent_after = (await db.execute(select(func.count()).select_from(NotificationDelivery).where(NotificationDelivery.kind == "trigger"))).scalar()
    assert sent_after == sent_before, "re-trigger inside the cooldown must not notify again"


async def test_after_cooldown_a_new_alert_is_created(db):
    a = await alerting.raise_alert(db, "device_offline", "device_offline:3", "z", "m")
    await alerting.resolve_alert(db, "device_offline:3")
    a.resolved_at = datetime.now(timezone.utc) - timedelta(hours=2)  # older than the 600 s cooldown
    await db.flush()
    b = await alerting.raise_alert(db, "device_offline", "device_offline:3", "z", "m")
    assert b.id != a.id


async def test_disabled_rule_raises_nothing(db):
    rule = (await db.execute(select(AlertRule).where(AlertRule.type == "high_cpu"))).scalar_one()
    rule.enabled = False
    await db.flush()
    alerting.invalidate_rule_cache()
    assert await alerting.raise_alert(db, "high_cpu", "system:cpu", "cpu", "m") is None
    rule.enabled = True
    alerting.invalidate_rule_cache()


def test_redact_error_hides_channel_secrets():
    c = NotificationChannel(name="tg", type="telegram", enabled=True, min_severity="info",
                            config_enc=encrypt_json({"bot_token": "123456:ABCDEFGHIJKLMNOPQRSTUVWXYZ", "chat_id": "1"}))
    msg = alerting.redact_error(Exception("POST https://api.telegram.org/bot123456:ABCDEFGHIJKLMNOPQRSTUVWXYZ/sendMessage failed"), c)
    assert "ABCDEFGHIJKLMNOPQRSTUVWXYZ" not in msg
