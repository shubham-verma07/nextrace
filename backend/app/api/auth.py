from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import get_settings
from ..db import get_session
from ..models import AuditLog, User, UserSession
from ..security import (
    ROLES,
    SESSION_COOKIE,
    audit,
    create_session,
    current_user,
    destroy_session,
    hash_password,
    limiter,
    require_admin,
    validate_password_strength,
    verify_password,
)
from ..services.settings_store import get_section
from .common import page_params, to_dict

router = APIRouter(prefix="/api/auth", tags=["auth"])
users_router = APIRouter(prefix="/api/users", tags=["users"])


class LoginIn(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=256)


def user_out(u: User) -> dict:
    return {"id": u.id, "username": u.username, "role": u.role, "enabled": u.enabled,
            "created_at": u.created_at, "last_login": u.last_login}


@router.post("/login")
async def login(body: LoginIn, request: Request, response: Response, db: AsyncSession = Depends(get_session)):
    ip = request.client.host if request.client else "?"
    limiter.check(f"login:{ip}", 10, 60)
    sec = await get_section(db, "security")
    user = (await db.execute(select(User).where(User.username == body.username))).scalar_one_or_none()
    now = datetime.now(timezone.utc)
    if user and user.locked_until and user.locked_until > now:
        raise HTTPException(429, "Account temporarily locked after repeated failures")
    if not user or not user.enabled or not verify_password(body.password, user.password_hash):
        if user:
            user.failed_logins += 1
            if user.failed_logins >= sec["max_failed_logins"]:
                user.locked_until = now + timedelta(minutes=sec["lockout_minutes"])
                user.failed_logins = 0
        await audit(db, "login_failed", None, body.username[:64], request=request)
        await db.commit()
        raise HTTPException(401, "Invalid username or password")
    user.failed_logins = 0
    user.locked_until = None
    user.last_login = now
    token = await create_session(db, user, request)
    await audit(db, "login", user, request=request)
    await db.commit()
    response.set_cookie(
        SESSION_COOKIE, token, httponly=True, samesite="strict", secure=get_settings().cookie_secure,
        max_age=get_settings().session_hours * 3600, path="/",
    )
    return {"user": user_out(user)}


@router.post("/logout")
async def logout(request: Request, response: Response, db: AsyncSession = Depends(get_session)):
    token = request.cookies.get(SESSION_COOKIE)
    if token:
        await destroy_session(db, token)
        await db.commit()
    response.delete_cookie(SESSION_COOKIE, path="/")
    return {"ok": True}


@router.get("/me")
async def me(user: User = Depends(current_user)):
    return user_out(user)


class PasswordIn(BaseModel):
    current_password: str
    new_password: str = Field(min_length=10, max_length=128)


@router.post("/password")
async def change_password(body: PasswordIn, request: Request, user: User = Depends(current_user), db: AsyncSession = Depends(get_session)):
    if not verify_password(body.current_password, user.password_hash):
        raise HTTPException(400, "Current password is incorrect")
    validate_password_strength(body.new_password)
    u = await db.get(User, user.id)
    u.password_hash = hash_password(body.new_password)
    # invalidate other sessions
    for s in (await db.execute(select(UserSession).where(UserSession.user_id == u.id))).scalars():
        await db.delete(s)
    await audit(db, "password_changed", u, request=request)
    await db.commit()
    return {"ok": True, "detail": "Password changed; please sign in again"}


# ---------------------------------------------------------------- users (admin)
class UserIn(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$")
    password: str = Field(min_length=10, max_length=128)
    role: str = Field(pattern="^(admin|operator|viewer)$")


class UserPatch(BaseModel):
    role: str | None = Field(None, pattern="^(admin|operator|viewer)$")
    enabled: bool | None = None
    password: str | None = Field(None, min_length=10, max_length=128)


@users_router.get("")
async def list_users(_: User = Depends(require_admin), db: AsyncSession = Depends(get_session)):
    return [user_out(u) for u in (await db.execute(select(User).order_by(User.username))).scalars()]


@users_router.post("")
async def create_user(body: UserIn, request: Request, admin: User = Depends(require_admin), db: AsyncSession = Depends(get_session)):
    validate_password_strength(body.password)
    if (await db.execute(select(User).where(User.username == body.username))).scalar_one_or_none():
        raise HTTPException(409, "Username already exists")
    u = User(username=body.username, password_hash=hash_password(body.password), role=body.role)
    db.add(u)
    await audit(db, "user_created", admin, body.username, {"role": body.role}, request)
    await db.commit()
    return user_out(u)


@users_router.patch("/{user_id}")
async def update_user(user_id: int, body: UserPatch, request: Request, admin: User = Depends(require_admin), db: AsyncSession = Depends(get_session)):
    u = await db.get(User, user_id)
    if not u:
        raise HTTPException(404, "User not found")
    if u.id == admin.id and (body.enabled is False or (body.role and body.role != "admin")):
        raise HTTPException(400, "You cannot disable or demote your own account")
    changes = {}
    if body.role:
        u.role = body.role
        changes["role"] = body.role
    if body.enabled is not None:
        u.enabled = body.enabled
        changes["enabled"] = body.enabled
    if body.password:
        validate_password_strength(body.password)
        u.password_hash = hash_password(body.password)
        changes["password"] = "reset"
    if body.enabled is False or body.password:
        for s in (await db.execute(select(UserSession).where(UserSession.user_id == u.id))).scalars():
            await db.delete(s)
    await audit(db, "user_updated", admin, u.username, changes, request)
    await db.commit()
    return user_out(u)


@users_router.delete("/{user_id}")
async def delete_user(user_id: int, request: Request, admin: User = Depends(require_admin), db: AsyncSession = Depends(get_session)):
    u = await db.get(User, user_id)
    if not u:
        raise HTTPException(404, "User not found")
    if u.id == admin.id:
        raise HTTPException(400, "You cannot delete your own account")
    admins = (await db.execute(select(func.count()).select_from(User).where(User.role == "admin", User.enabled.is_(True)))).scalar()
    if u.role == "admin" and admins <= 1:
        raise HTTPException(400, "Cannot delete the last administrator")
    await db.delete(u)
    await audit(db, "user_deleted", admin, u.username, None, request)
    await db.commit()
    return {"ok": True}


@users_router.get("/audit")
async def audit_log(
    action: str | None = None,
    pg: tuple[int, int] = Depends(page_params),
    _: User = Depends(require_admin),
    db: AsyncSession = Depends(get_session),
):
    page, size = pg
    q = select(AuditLog)
    cq = select(func.count()).select_from(AuditLog)
    if action:
        q = q.where(AuditLog.action == action)
        cq = cq.where(AuditLog.action == action)
    total = (await db.execute(cq)).scalar()
    rows = (await db.execute(q.order_by(AuditLog.ts.desc()).offset((page - 1) * size).limit(size))).scalars()
    return {"total": total, "items": [to_dict(r) for r in rows]}


async def ensure_admin(db: AsyncSession) -> str | None:
    """Create the initial admin on first start. Returns a generated password if one was created."""
    import secrets
    import logging

    count = (await db.execute(select(func.count()).select_from(User))).scalar()
    if count:
        return None
    s = get_settings()
    password = s.admin_password or secrets.token_urlsafe(14)
    db.add(User(username=s.admin_username, password_hash=hash_password(password), role="admin"))
    await db.commit()
    if not s.admin_password:
        logging.getLogger("nextrace").warning(
            "Created initial admin user '%s' with generated password: %s  (change it after first login)", s.admin_username, password
        )
        return password
    return None


_ = ROLES
