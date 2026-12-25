from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import get_session
from ..models import Alert, AlertRule, Device, Event, NotificationChannel, NotificationDelivery, User
from ..security import audit, decrypt_json, encrypt_json, rate_limit, require_admin, require_operator, require_viewer
from ..services.alerting import emit_event, invalidate_rule_cache, send_via_channel
from .common import page_params, to_dict

events_router = APIRouter(prefix="/api/events", tags=["events"])
alerts_router = APIRouter(prefix="/api/alerts", tags=["alerts"])


def _event_query(q, type, severity, device_id, subnet_id, start, end, search):
    if type:
        q = q.where(Event.type.in_(type.split(",")))
    if severity:
        q = q.where(Event.severity.in_(severity.split(",")))
    if device_id:
        q = q.where(Event.device_id == device_id)
    if subnet_id:
        q = q.where(Event.subnet_id == subnet_id)
    if start:
        q = q.where(Event.ts >= start)
    if end:
        q = q.where(Event.ts <= end)
    if search:
        q = q.where(Event.message.ilike(f"%{search}%"))
    return q


@events_router.get("")
async def list_events(
    type: str | None = None, severity: str | None = None, device_id: int | None = None, subnet_id: int | None = None,
    start: datetime | None = None, end: datetime | None = None, q: str | None = Query(None, max_length=128),
    pg: tuple[int, int] = Depends(page_params), _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session),
):
    page, size = pg
    base = _event_query(select(Event), type, severity, device_id, subnet_id, start, end, q)
    total = (await db.execute(select(func.count()).select_from(base.subquery()))).scalar()
    rows = (await db.execute(base.order_by(Event.ts.desc(), Event.id.desc()).offset((page - 1) * size).limit(size))).scalars().all()
    names = {d.id: d.name for d in (await db.execute(select(Device).where(Device.id.in_({r.device_id for r in rows if r.device_id} or {0})))).scalars()}
    return {"total": total, "items": [{**to_dict(r), "device_name": names.get(r.device_id)} for r in rows]}


@events_router.get("/types")
async def event_types(_: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    rows = (await db.execute(select(Event.type, func.count()).group_by(Event.type).order_by(Event.type))).all()
    return [{"type": t, "count": c} for t, c in rows]


# ---------------------------------------------------------------- alerts
@alerts_router.get("")
async def list_alerts(
    status: str | None = Query(None, description="active|acknowledged|resolved|open"), severity: str | None = None,
    type: str | None = None, device_id: int | None = None, pg: tuple[int, int] = Depends(page_params),
    _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session),
):
    page, size = pg
    q = select(Alert)
    if status == "open":
        q = q.where(Alert.status != "resolved")
    elif status:
        q = q.where(Alert.status.in_(status.split(",")))
    if severity:
        q = q.where(Alert.severity.in_(severity.split(",")))
    if type:
        q = q.where(Alert.type.in_(type.split(",")))
    if device_id:
        q = q.where(Alert.device_id == device_id)
    total = (await db.execute(select(func.count()).select_from(q.subquery()))).scalar()
    rows = (await db.execute(q.order_by(Alert.last_triggered.desc()).offset((page - 1) * size).limit(size))).scalars().all()
    names = {d.id: d.name for d in (await db.execute(select(Device).where(Device.id.in_({r.device_id for r in rows if r.device_id} or {0})))).scalars()}
    return {"total": total, "items": [{**to_dict(r), "device_name": names.get(r.device_id)} for r in rows]}


@alerts_router.get("/counts")
async def alert_counts(_: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    rows = (await db.execute(select(Alert.status, Alert.severity, func.count()).where(Alert.status != "resolved").group_by(Alert.status, Alert.severity))).all()
    return [{"status": s, "severity": v, "count": c} for s, v, c in rows]


class AckIn(BaseModel):
    note: str | None = Field(None, max_length=500)


@alerts_router.post("/{alert_id}/acknowledge")
async def acknowledge(alert_id: int, body: AckIn, request: Request, user: User = Depends(require_operator), db: AsyncSession = Depends(get_session)):
    a = await db.get(Alert, alert_id)
    if not a:
        raise HTTPException(404, "Alert not found")
    if a.status == "resolved":
        raise HTTPException(400, "Alert is already resolved")
    a.status = "acknowledged"
    a.acknowledged_by = user.username
    a.acknowledged_at = datetime.now(timezone.utc)
    if body.note:
        a.details = {**(a.details or {}), "ack_note": body.note}
    await audit(db, "alert_acknowledged", user, f"alert {a.id}", None, request)
    await db.commit()
    return to_dict(a)


@alerts_router.post("/{alert_id}/resolve")
async def resolve(alert_id: int, body: AckIn, request: Request, user: User = Depends(require_operator), db: AsyncSession = Depends(get_session)):
    a = await db.get(Alert, alert_id)
    if not a:
        raise HTTPException(404, "Alert not found")
    if a.status == "resolved":
        raise HTTPException(400, "Alert is already resolved")
    a.status = "resolved"
    a.resolved_by = user.username
    a.resolved_at = datetime.now(timezone.utc)
    if body.note:
        a.details = {**(a.details or {}), "resolution": body.note}
    await audit(db, "alert_resolved", user, f"alert {a.id}", None, request)
    await db.commit()
    return to_dict(a)


@alerts_router.get("/rules")
async def rules(_: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    return [to_dict(r) for r in (await db.execute(select(AlertRule).order_by(AlertRule.type))).scalars()]


class RulePatch(BaseModel):
    enabled: bool | None = None
    severity: str | None = Field(None, pattern="^(info|warning|critical)$")
    threshold: float | None = Field(None, ge=0, le=100000)
    cooldown_s: int | None = Field(None, ge=0, le=7 * 86400)
    notify: bool | None = None
    notify_on_resolve: bool | None = None
    channel_ids: list[int] | None = None


@alerts_router.patch("/rules/{rule_id}")
async def update_rule(rule_id: int, body: RulePatch, request: Request, user: User = Depends(require_admin), db: AsyncSession = Depends(get_session)):
    r = await db.get(AlertRule, rule_id)
    if not r:
        raise HTTPException(404, "Rule not found")
    data = body.model_dump(exclude_unset=True)
    for k, v in data.items():
        setattr(r, k, v)
    invalidate_rule_cache()
    await emit_event(db, "monitoring_config_changed", f"Alert rule '{r.name}' changed by {user.username}", details={k: str(v) for k, v in data.items()})
    await audit(db, "alert_rule_updated", user, r.type, data, request)
    await db.commit()
    return to_dict(r)


# ---------------------------------------------------------------- notification channels
SECRET_KEYS = {"password", "bot_token", "secret_value"}


class ChannelIn(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    type: str = Field(pattern="^(email|telegram|webhook)$")
    enabled: bool = True
    min_severity: str = Field("warning", pattern="^(info|warning|critical)$")
    config: dict

    @field_validator("config")
    @classmethod
    def check_size(cls, v):
        if len(str(v)) > 4000:
            raise ValueError("config too large")
        return v


class ChannelPatch(BaseModel):
    name: str | None = Field(None, max_length=64)
    enabled: bool | None = None
    min_severity: str | None = Field(None, pattern="^(info|warning|critical)$")
    config: dict | None = None


def _validate_channel(type: str, cfg: dict) -> dict:
    import re

    if type == "email":
        req = ["smtp_host", "from_address", "to_addresses"]
        if isinstance(cfg.get("to_addresses"), str):
            cfg["to_addresses"] = [a.strip() for a in cfg["to_addresses"].split(",") if a.strip()]
        for addr in [cfg.get("from_address", "")] + list(cfg.get("to_addresses") or []):
            if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", addr or ""):
                raise HTTPException(400, f"Invalid email address: {addr}")
        if cfg.get("security", "starttls") not in ("starttls", "ssl", "none"):
            raise HTTPException(400, "security must be starttls, ssl or none")
        cfg["smtp_port"] = int(cfg.get("smtp_port") or 587)
    elif type == "telegram":
        req = ["bot_token", "chat_id"]
        if not re.match(r"^\d+:[A-Za-z0-9_-]{20,}$", str(cfg.get("bot_token", ""))):
            raise HTTPException(400, "Invalid Telegram bot token format")
    else:
        req = ["url"]
        if not str(cfg.get("url", "")).startswith(("https://", "http://")):
            raise HTTPException(400, "Webhook URL must be http(s)")
        if cfg.get("secret_header") and not re.match(r"^[A-Za-z0-9-]{1,64}$", cfg["secret_header"]):
            raise HTTPException(400, "Invalid header name")
    for k in req:
        if not cfg.get(k):
            raise HTTPException(400, f"{type} channel requires '{k}'")
    return cfg


def channel_out(c: NotificationChannel) -> dict:
    cfg = decrypt_json(c.config_enc)
    safe = {k: ("********" if k in SECRET_KEYS and v else v) for k, v in cfg.items()}
    return {"id": c.id, "name": c.name, "type": c.type, "enabled": c.enabled, "min_severity": c.min_severity, "config": safe, "created_at": c.created_at}


@alerts_router.get("/channels")
async def list_channels(_: User = Depends(require_admin), db: AsyncSession = Depends(get_session)):
    return [channel_out(c) for c in (await db.execute(select(NotificationChannel).order_by(NotificationChannel.name))).scalars()]


@alerts_router.post("/channels")
async def create_channel(body: ChannelIn, request: Request, user: User = Depends(require_admin), db: AsyncSession = Depends(get_session)):
    cfg = _validate_channel(body.type, dict(body.config))
    c = NotificationChannel(name=body.name, type=body.type, enabled=body.enabled, min_severity=body.min_severity, config_enc=encrypt_json(cfg))
    db.add(c)
    await audit(db, "channel_created", user, body.name, {"type": body.type}, request)
    await db.commit()
    return channel_out(c)


@alerts_router.patch("/channels/{channel_id}")
async def update_channel(channel_id: int, body: ChannelPatch, request: Request, user: User = Depends(require_admin), db: AsyncSession = Depends(get_session)):
    c = await db.get(NotificationChannel, channel_id)
    if not c:
        raise HTTPException(404, "Channel not found")
    if body.config is not None:
        old = decrypt_json(c.config_enc)
        new = dict(body.config)
        for k in SECRET_KEYS:  # masked value means "keep existing secret"
            if new.get(k) in ("********", None, "") and old.get(k):
                new[k] = old[k]
        c.config_enc = encrypt_json(_validate_channel(c.type, new))
    for k in ("name", "enabled", "min_severity"):
        v = getattr(body, k)
        if v is not None:
            setattr(c, k, v)
    await audit(db, "channel_updated", user, c.name, None, request)
    await db.commit()
    return channel_out(c)


@alerts_router.delete("/channels/{channel_id}")
async def delete_channel(channel_id: int, request: Request, user: User = Depends(require_admin), db: AsyncSession = Depends(get_session)):
    c = await db.get(NotificationChannel, channel_id)
    if not c:
        raise HTTPException(404, "Channel not found")
    await db.delete(c)
    await audit(db, "channel_deleted", user, c.name, None, request)
    await db.commit()
    return {"ok": True}


@alerts_router.post("/channels/{channel_id}/test", dependencies=[Depends(rate_limit("channel_test", 10, 60))])
async def test_channel(channel_id: int, request: Request, user: User = Depends(require_admin), db: AsyncSession = Depends(get_session)):
    from ..services.alerting import redact_error

    c = await db.get(NotificationChannel, channel_id)
    if not c:
        raise HTTPException(404, "Channel not found")
    d = NotificationDelivery(channel_id=c.id, channel_name=c.name, kind="test", status="pending", attempts=1)
    try:
        await send_via_channel(c, None, "test")
        d.status, d.sent_at = "sent", datetime.now(timezone.utc)
    except Exception as e:  # noqa: BLE001
        d.status, d.error = "failed", redact_error(e, c)
    db.add(d)
    await audit(db, "channel_tested", user, c.name, {"status": d.status}, request)
    await db.commit()
    return {"status": d.status, "error": d.error}


@alerts_router.get("/deliveries")
async def deliveries(alert_id: int | None = None, pg: tuple[int, int] = Depends(page_params), _: User = Depends(require_operator), db: AsyncSession = Depends(get_session)):
    page, size = pg
    q = select(NotificationDelivery)
    if alert_id:
        q = q.where(NotificationDelivery.alert_id == alert_id)
    total = (await db.execute(select(func.count()).select_from(q.subquery()))).scalar()
    rows = (await db.execute(q.order_by(NotificationDelivery.ts.desc()).offset((page - 1) * size).limit(size))).scalars()
    return {"total": total, "items": [to_dict(r) for r in rows]}
