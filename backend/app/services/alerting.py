"""Events, alert lifecycle (dedup / cooldown / ack / resolve) and notification delivery.

Notifications use an outbox: raising an alert writes `pending` delivery rows in the
same transaction, and the worker's notifier job sends them with retries. This keeps
alert state and notification history consistent even if a channel is down.
"""
from __future__ import annotations

import asyncio
import json
import logging
import smtplib
import ssl
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage

import httpx
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import Alert, AlertRule, Event, NotificationChannel, NotificationDelivery
from ..security import decrypt_json

log = logging.getLogger("nextrace.alerts")

SEVERITY_ORDER = {"info": 0, "warning": 1, "critical": 2}

# type: (name, severity, threshold, cooldown_s, notify)
DEFAULT_RULES: dict[str, tuple[str, str, float | None, int, bool]] = {
    "device_offline": ("Device offline", "critical", None, 600, True),
    "device_online": ("Device back online", "info", None, 0, False),
    "new_device": ("New device detected", "info", None, 3600, False),
    "unknown_device": ("Unknown device detected", "warning", None, 3600, True),
    "ip_changed": ("Device IP changed", "info", None, 3600, False),
    "duplicate_ip": ("Duplicate IP suspected", "critical", None, 3600, True),
    "gateway_unavailable": ("Gateway unavailable", "critical", None, 600, True),
    "switch_unavailable": ("Switch unavailable", "critical", None, 600, True),
    "interface_down": ("Interface down", "warning", None, 600, True),
    "high_latency": ("High latency", "warning", None, 900, True),
    "packet_loss": ("Packet loss", "warning", None, 900, True),
    "high_bandwidth": ("High bandwidth utilization", "warning", 85.0, 900, True),
    "traffic_spike": ("Traffic spike", "warning", 4.0, 1800, False),
    "interface_errors": ("Interface errors", "warning", 10.0, 1800, True),
    "interface_drops": ("Interface drops", "warning", 100.0, 1800, False),
    "high_cpu": ("High CPU usage", "warning", 90.0, 1800, True),
    "high_memory": ("High memory usage", "warning", 90.0, 1800, True),
    "high_swap": ("High swap usage", "warning", 80.0, 1800, True),
    "high_disk": ("High disk utilization", "warning", 90.0, 3600, True),
    "disk_io_anomaly": ("Disk I/O anomaly", "warning", 5.0, 3600, False),
    "monitoring_host_failure": ("Monitoring worker failure", "critical", None, 900, True),
    # network intelligence / security (0002)
    "router_unavailable": ("Router unavailable", "critical", None, 600, True),
    "device_disappeared": ("Device disappeared", "warning", None, 3600, False),
    "mac_changed": ("MAC address changed", "warning", None, 3600, True),
    "new_port": ("New open port", "warning", None, 3600, True),
    "port_closed": ("Port closed or filtered", "info", None, 3600, False),
    "unexpected_service": ("Unexpected service change", "warning", None, 3600, True),
    "snmp_unavailable": ("SNMP device unavailable", "warning", 2.0, 900, True),
    "dns_failure": ("DNS server failure", "critical", None, 900, True),
    "ssl_expiry": ("TLS certificate expiring", "warning", 14.0, 86400, True),
    "new_neighbor": ("New ARP neighbor", "info", None, 3600, False),
}


async def emit_event(
    db: AsyncSession,
    type: str,
    message: str,
    severity: str = "info",
    device_id: int | None = None,
    subnet_id: int | None = None,
    interface_id: int | None = None,
    details: dict | None = None,
) -> Event:
    ev = Event(
        type=type, message=message, severity=severity, device_id=device_id,
        subnet_id=subnet_id, interface_id=interface_id, details=details,
    )
    db.add(ev)
    return ev


async def ensure_default_rules(db: AsyncSession) -> None:
    existing = set((await db.execute(select(AlertRule.type))).scalars())
    for t, (name, sev, thr, cd, notify) in DEFAULT_RULES.items():
        if t not in existing:
            db.add(AlertRule(type=t, name=name, severity=sev, threshold=thr, cooldown_s=cd, notify=notify))
    await db.flush()


_rule_cache: dict[str, AlertRule] = {}
_rule_cache_at: datetime | None = None


async def get_rule(db: AsyncSession, type: str) -> AlertRule | None:
    global _rule_cache_at
    now = datetime.now(timezone.utc)
    if _rule_cache_at is None or (now - _rule_cache_at).total_seconds() > 30:
        rules = (await db.execute(select(AlertRule))).scalars().all()
        _rule_cache.clear()
        for r in rules:
            db.expunge(r)
            _rule_cache[r.type] = r
        _rule_cache_at = now
    return _rule_cache.get(type)


def invalidate_rule_cache() -> None:
    global _rule_cache_at
    _rule_cache_at = None


async def rule_threshold(db: AsyncSession, type: str, default: float | None = None) -> float | None:
    r = await get_rule(db, type)
    if r is None or not r.enabled:
        return None
    return r.threshold if r.threshold is not None else default


async def _queue_notifications(db: AsyncSession, alert: Alert, rule: AlertRule, kind: str) -> None:
    q = select(NotificationChannel).where(NotificationChannel.enabled.is_(True))
    if rule.channel_ids:
        q = q.where(NotificationChannel.id.in_(rule.channel_ids))
    for ch in (await db.execute(q)).scalars():
        if SEVERITY_ORDER.get(alert.severity, 0) < SEVERITY_ORDER.get(ch.min_severity, 1) and kind == "trigger":
            continue
        db.add(
            NotificationDelivery(
                alert_id=alert.id, channel_id=ch.id, channel_name=ch.name, kind=kind,
                status="pending", attempts=0, next_attempt_at=datetime.now(timezone.utc),
            )
        )


# alert types that claim a device is unreachable; never raised for inventory-only devices
AVAILABILITY_ALERTS = {"device_offline", "device_disappeared", "snmp_unavailable", "gateway_unavailable", "switch_unavailable",
                       "router_unavailable", "packet_loss", "high_latency", "interface_down"}


async def raise_alert(
    db: AsyncSession,
    type: str,
    dedup_key: str,
    title: str,
    message: str,
    device_id: int | None = None,
    interface_id: int | None = None,
    details: dict | None = None,
    severity: str | None = None,
    auto_resolve: bool = False,
) -> Alert | None:
    """Raise (or refresh) an alert. Returns None when the rule is disabled.

    * An open alert with the same dedup key is updated in place (no new notification).
    * A resolved alert with the same key inside the cooldown window is re-opened and
      only notified again once the cooldown has elapsed since the last notification.
    """
    rule = await get_rule(db, type)
    if rule is None or not rule.enabled:
        return None
    if device_id is not None and type in AVAILABILITY_ALERTS:
        from ..models import Device

        inv = (await db.execute(select(Device.inventory_only).where(Device.id == device_id))).scalar()
        if inv:
            return None  # inventory-only devices are never polled, so they can never be "offline"
    now = datetime.now(timezone.utc)
    sev = severity or rule.severity
    existing = (
        await db.execute(
            select(Alert).where(Alert.dedup_key == dedup_key, Alert.status != "resolved").limit(1)
        )
    ).scalar_one_or_none()
    if existing and not auto_resolve:
        existing.last_triggered = now
        existing.occurrences += 1
        existing.message = message
        if details:
            existing.details = details
        return existing

    notify = rule.notify
    alert = None
    if rule.cooldown_s and not auto_resolve:
        recent = (
            await db.execute(
                select(Alert)
                .where(
                    Alert.dedup_key == dedup_key,
                    Alert.status == "resolved",
                    Alert.resolved_at > now - timedelta(seconds=rule.cooldown_s),
                )
                .order_by(Alert.resolved_at.desc())
                .limit(1)
            )
        ).scalar_one_or_none()
        if recent:
            alert = recent
            alert.status = "active"
            alert.resolved_at = None
            alert.resolved_by = None
            alert.acknowledged_at = None
            alert.acknowledged_by = None
            alert.last_triggered = now
            alert.occurrences += 1
            alert.message = message
            if alert.last_notified_at and (now - alert.last_notified_at).total_seconds() < rule.cooldown_s:
                notify = False
    if alert is None:
        alert = Alert(
            type=type, dedup_key=dedup_key, severity=sev, title=title, message=message,
            device_id=device_id, interface_id=interface_id, details=details,
            first_triggered=now, last_triggered=now, occurrences=1,
        )
        if auto_resolve:
            alert.status = "resolved"
            alert.resolved_at = now
            alert.resolved_by = "auto"
        db.add(alert)
    await db.flush()
    if notify:
        alert.last_notified_at = now
        await _queue_notifications(db, alert, rule, "trigger")
    return alert


async def resolve_alert(db: AsyncSession, dedup_key: str, by: str = "auto", note: str | None = None) -> Alert | None:
    alert = (
        await db.execute(select(Alert).where(Alert.dedup_key == dedup_key, Alert.status != "resolved").limit(1))
    ).scalar_one_or_none()
    if not alert:
        return None
    alert.status = "resolved"
    alert.resolved_at = datetime.now(timezone.utc)
    alert.resolved_by = by
    if note:
        alert.details = {**(alert.details or {}), "resolution": note}
    rule = await get_rule(db, alert.type)
    if rule and rule.notify and rule.notify_on_resolve and alert.last_notified_at:
        await db.flush()
        await _queue_notifications(db, alert, rule, "resolve")
    return alert


async def resolve_prefix(db: AsyncSession, prefix: str, keep: set[str], by: str = "auto") -> None:
    """Resolve every open alert whose key starts with prefix and is not in keep."""
    rows = (
        await db.execute(select(Alert).where(Alert.dedup_key.like(prefix + "%"), Alert.status != "resolved"))
    ).scalars().all()
    for a in rows:
        if a.dedup_key not in keep:
            await resolve_alert(db, a.dedup_key, by)


# --------------------------------------------------------------------------- notification channels
def render(alert: Alert | None, kind: str) -> tuple[str, str]:
    if alert is None:
        return "NexTrace test notification", "This is a test notification from NexTrace."
    prefix = "RESOLVED" if kind == "resolve" else alert.severity.upper()
    subject = f"[NexTrace {prefix}] {alert.title}"
    lines = [alert.message, "", f"Type: {alert.type}", f"Severity: {alert.severity}",
             f"First triggered: {alert.first_triggered:%Y-%m-%d %H:%M:%S %Z}", f"Occurrences: {alert.occurrences}"]
    if kind == "resolve" and alert.resolved_at:
        lines.append(f"Resolved: {alert.resolved_at:%Y-%m-%d %H:%M:%S %Z} by {alert.resolved_by}")
    return subject, "\n".join(lines)


def _send_email_sync(cfg: dict, subject: str, body: str) -> None:
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = cfg["from_address"]
    msg["To"] = ", ".join(cfg["to_addresses"])
    msg.set_content(body)
    host, port = cfg["smtp_host"], int(cfg.get("smtp_port", 587))
    security = cfg.get("security", "starttls")
    ctx = ssl.create_default_context()
    if security == "ssl":
        server = smtplib.SMTP_SSL(host, port, timeout=15, context=ctx)
    else:
        server = smtplib.SMTP(host, port, timeout=15)
    try:
        if security == "starttls":
            server.starttls(context=ctx)
        if cfg.get("username"):
            server.login(cfg["username"], cfg.get("password", ""))
        server.send_message(msg)
    finally:
        try:
            server.quit()
        except smtplib.SMTPException:
            pass


async def send_via_channel(channel: NotificationChannel, alert: Alert | None, kind: str) -> None:
    cfg = decrypt_json(channel.config_enc)
    subject, body = render(alert, kind)
    if channel.type == "email":
        await asyncio.to_thread(_send_email_sync, cfg, subject, body)
    elif channel.type == "telegram":
        url = f"https://api.telegram.org/bot{cfg['bot_token']}/sendMessage"
        async with httpx.AsyncClient(timeout=15) as c:
            r = await c.post(url, json={"chat_id": cfg["chat_id"], "text": f"{subject}\n\n{body}"})
        if r.status_code != 200:
            raise RuntimeError(f"Telegram API returned HTTP {r.status_code}")
    elif channel.type == "webhook":
        payload = {
            "source": "nextrace",
            "kind": kind,
            "subject": subject,
            "text": body,
            "alert": None if alert is None else {
                "id": alert.id, "type": alert.type, "severity": alert.severity, "status": alert.status,
                "title": alert.title, "message": alert.message, "device_id": alert.device_id,
                "first_triggered": alert.first_triggered.isoformat(), "last_triggered": alert.last_triggered.isoformat(),
                "occurrences": alert.occurrences,
            },
        }
        headers = {"Content-Type": "application/json"}
        if cfg.get("secret_header") and cfg.get("secret_value"):
            headers[cfg["secret_header"]] = cfg["secret_value"]
        async with httpx.AsyncClient(timeout=15, verify=cfg.get("verify_tls", True)) as c:
            r = await c.post(cfg["url"], content=json.dumps(payload), headers=headers)
        if r.status_code >= 300:
            raise RuntimeError(f"Webhook returned HTTP {r.status_code}")
    else:
        raise RuntimeError(f"Unknown channel type {channel.type}")


def redact_error(err: Exception, channel: NotificationChannel) -> str:
    """Make sure tokens/passwords never end up in the delivery log."""
    text = str(err)[:500] or err.__class__.__name__
    cfg = decrypt_json(channel.config_enc)
    for k in ("bot_token", "password", "secret_value"):
        v = cfg.get(k)
        if v:
            text = text.replace(str(v), "***")
    return text


async def process_outbox(db: AsyncSession, max_attempts: int = 5) -> int:
    now = datetime.now(timezone.utc)
    rows = (
        await db.execute(
            select(NotificationDelivery)
            .where(NotificationDelivery.status == "pending",
                   or_(NotificationDelivery.next_attempt_at.is_(None), NotificationDelivery.next_attempt_at <= now))
            .order_by(NotificationDelivery.id)
            .limit(50)
        )
    ).scalars().all()
    sent = 0
    for d in rows:
        ch = await db.get(NotificationChannel, d.channel_id) if d.channel_id else None
        alert = await db.get(Alert, d.alert_id) if d.alert_id else None
        if ch is None or not ch.enabled:
            d.status = "failed"
            d.error = "channel removed or disabled"
            continue
        d.attempts += 1
        try:
            await send_via_channel(ch, alert, d.kind)
            d.status = "sent"
            d.sent_at = datetime.now(timezone.utc)
            d.error = None
            sent += 1
        except Exception as e:  # noqa: BLE001 - any channel failure is recorded
            d.error = redact_error(e, ch)
            if d.attempts >= max_attempts:
                d.status = "failed"
            else:
                d.next_attempt_at = now + timedelta(seconds=30 * 2 ** d.attempts)
            log.warning("Notification via %s failed (attempt %s): %s", ch.name, d.attempts, d.error)
    await db.commit()
    return sent
