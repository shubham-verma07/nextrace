"""Authentication, authorization, secret encryption, rate limiting and audit logging."""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import secrets
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path

import bcrypt
from cryptography.fernet import Fernet, InvalidToken
from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .config import get_settings
from .db import get_session
from .models import AuditLog, User, UserSession

log = logging.getLogger("nextrace.security")

SESSION_COOKIE = "nextrace_session"
ROLES = {"viewer": 0, "operator": 1, "admin": 2}

# ----------------------------------------------------------------- secret key / encryption
_secret_cache: str | None = None


def secret_key() -> str:
    """Return the server secret. Falls back to a generated key file for development."""
    global _secret_cache
    if _secret_cache:
        return _secret_cache
    key = get_settings().secret_key
    if not key:
        path = Path(os.getenv("NEXTRACE_DATA_DIR", "./data")) / "secret_key"
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            key = path.read_text().strip()
        else:
            key = secrets.token_urlsafe(48)
            path.write_text(key)
            os.chmod(path, 0o600)
        log.warning("NEXTRACE_SECRET_KEY not set; using key file %s", path)
    if len(key) < 32:
        raise RuntimeError("NEXTRACE_SECRET_KEY must be at least 32 characters")
    _secret_cache = key
    return key


def _fernet() -> Fernet:
    digest = hashlib.sha256(("nextrace-fernet:" + secret_key()).encode()).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def encrypt_secret(value: str | None) -> str | None:
    if value is None or value == "":
        return None
    return _fernet().encrypt(value.encode()).decode()


def decrypt_secret(token: str | None) -> str | None:
    if not token:
        return None
    try:
        return _fernet().decrypt(token.encode()).decode()
    except InvalidToken:
        log.error("Failed to decrypt stored secret (was NEXTRACE_SECRET_KEY changed?)")
        return None


def encrypt_json(data: dict) -> str:
    return _fernet().encrypt(json.dumps(data).encode()).decode()


def decrypt_json(token: str) -> dict:
    try:
        return json.loads(_fernet().decrypt(token.encode()))
    except (InvalidToken, ValueError):
        log.error("Failed to decrypt stored JSON secret")
        return {}


# ----------------------------------------------------------------- passwords
def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode()[:72], bcrypt.gensalt(rounds=12)).decode()


def verify_password(password: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode()[:72], hashed.encode())
    except ValueError:
        return False


def validate_password_strength(password: str) -> None:
    if len(password) < 10:
        raise HTTPException(400, "Password must be at least 10 characters")
    classes = sum(
        [
            any(c.islower() for c in password),
            any(c.isupper() for c in password),
            any(c.isdigit() for c in password),
            any(not c.isalnum() for c in password),
        ]
    )
    if classes < 3:
        raise HTTPException(400, "Password must mix at least three of: lowercase, uppercase, digits, symbols")


# ----------------------------------------------------------------- sessions
def _hash_token(token: str) -> str:
    return hashlib.sha256((secret_key() + token).encode()).hexdigest()


async def create_session(db: AsyncSession, user: User, request: Request) -> str:
    token = secrets.token_urlsafe(32)
    s = UserSession(
        token_hash=_hash_token(token),
        user_id=user.id,
        expires_at=datetime.now(timezone.utc) + timedelta(hours=get_settings().session_hours),
        ip=client_ip(request),
        user_agent=(request.headers.get("user-agent") or "")[:256],
    )
    db.add(s)
    await db.flush()
    return token


async def destroy_session(db: AsyncSession, token: str) -> None:
    res = await db.execute(select(UserSession).where(UserSession.token_hash == _hash_token(token)))
    s = res.scalar_one_or_none()
    if s:
        await db.delete(s)


def client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


async def current_user(request: Request, db: AsyncSession = Depends(get_session)) -> User:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        auth = request.headers.get("authorization", "")
        if auth.lower().startswith("bearer "):
            token = auth[7:].strip()
    if not token:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Not authenticated")
    res = await db.execute(select(UserSession).where(UserSession.token_hash == _hash_token(token)))
    sess = res.scalar_one_or_none()
    now = datetime.now(timezone.utc)
    if not sess or sess.expires_at < now or not sess.user.enabled:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Session expired")
    # sliding expiry, throttled to one write per minute
    if (now - sess.last_seen).total_seconds() > 60:
        sess.last_seen = now
        sess.expires_at = now + timedelta(hours=get_settings().session_hours)
        await db.commit()
    request.state.user = sess.user
    return sess.user


def require_role(role: str):
    level = ROLES[role]

    async def dep(user: User = Depends(current_user)) -> User:
        if ROLES.get(user.role, -1) < level:
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"Requires {role} role")
        return user

    return dep


require_viewer = require_role("viewer")
require_operator = require_role("operator")
require_admin = require_role("admin")


def csrf_check(request: Request) -> None:
    """Cookie-authenticated state-changing requests must carry the X-Requested-With header.

    Browsers do not allow cross-site forms to set custom headers, and the CORS policy
    does not allow other origins to send it, so this blocks CSRF in combination with
    the SameSite=Strict session cookie.
    """
    if request.method in {"GET", "HEAD", "OPTIONS"}:
        return
    if request.cookies.get(SESSION_COOKIE) and request.headers.get("x-requested-with") != "nextrace":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Missing CSRF header")


# ----------------------------------------------------------------- rate limiting
class RateLimiter:
    """Sliding-window in-memory limiter (per API process)."""

    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def check(self, key: str, limit: int, window_s: float, record: bool = True) -> None:
        """Raise 429 when ``key`` already has ``limit`` hits in the window; otherwise record a hit (unless record=False)."""
        now = time.monotonic()
        q = self._hits[key]
        while q and now - q[0] > window_s:
            q.popleft()
        if len(q) >= limit:
            retry = int(window_s - (now - q[0])) + 1
            raise HTTPException(
                status.HTTP_429_TOO_MANY_REQUESTS,
                f"Rate limit exceeded; retry in {retry}s",
                headers={"Retry-After": str(retry)},
            )
        if record:
            q.append(now)


limiter = RateLimiter()


def rate_limit(bucket: str, limit: int, window_s: float):
    async def dep(request: Request, user: User = Depends(current_user)) -> None:
        limiter.check(f"{bucket}:{user.id}", limit, window_s)

    return dep


# ----------------------------------------------------------------- audit
async def audit(
    db: AsyncSession,
    action: str,
    user: User | None = None,
    target: str | None = None,
    details: dict | None = None,
    request: Request | None = None,
) -> None:
    db.add(
        AuditLog(
            username=user.username if user else None,
            action=action,
            target=target,
            details=details,
            ip=client_ip(request) if request else None,
        )
    )
