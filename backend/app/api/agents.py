"""Endpoint agents: the agent-facing protocol (/api/agent/v1) and the management API (/api/agents).

Agent requests authenticate with ``X-NexTrace-Agent: <uuid>`` and ``Authorization: Bearer <credential>``.
They never use the browser session cookie, so CSRF does not apply. Agents only make outbound requests;
NexTrace never connects to an endpoint and offers no remote command execution.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import get_session
from ..models import EndpointAgent, EndpointAgentEvent, EndpointEnrollmentToken, EndpointInterface, User
from ..security import audit, client_ip, limiter, require_admin, require_viewer
from ..services import endpoint
from ..services.endpoint import AgentError
from ..services.settings_store import get_section
from .common import to_dict

agent_router = APIRouter(prefix="/api/agent/v1", tags=["agent protocol"])
router = APIRouter(prefix="/api/agents", tags=["endpoint agents"])

RELEASES_DIR = Path(os.getenv("NEXTRACE_AGENT_RELEASES", "/data/agent-releases"))
SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}")


def _err(e: AgentError) -> JSONResponse:
    return JSONResponse({"detail": e.message, "revoked": e.revoked}, status_code=e.status)


async def _https_guard(request: Request, db: AsyncSession) -> None:
    """Agent credentials must not cross the network in clear text. Loopback is allowed for local tests."""
    cfg = await get_section(db, "agents")
    if not cfg["require_https"] or request.url.scheme == "https":
        return
    ip = client_ip(request)
    try:
        if ip and ipaddress.ip_address(ip).is_loopback:
            return
    except ValueError:
        pass
    raise AgentError(403, "HTTPS is required for agent communication (Settings › Endpoint agents › require HTTPS)")


async def _agent(request: Request, db: AsyncSession) -> EndpointAgent:
    await _https_guard(request, db)
    auth = request.headers.get("authorization", "")
    cred = auth[7:].strip() if auth.lower().startswith("bearer ") else None
    return await endpoint.authenticate(db, request.headers.get("x-nextrace-agent"), cred)


async def _directives(db: AsyncSession, agent: EndpointAgent, config_hash: str | None) -> dict:
    cfg = await endpoint.agent_config(db, agent)
    out: dict = {"server_time": datetime.now(timezone.utc).isoformat(), "config_hash": cfg["hash"]}
    if config_hash != cfg["hash"]:
        out["config"] = cfg
    if await endpoint.needs_rotation(db, agent):
        out["rotate_credential"] = True
    upd = await _update_offer(db, agent)
    if upd:
        out["update"] = upd
    return out


# =========================================================================== agent protocol
@agent_router.post("/enroll")
async def agent_enroll(request: Request, body: dict = Body(...), db: AsyncSession = Depends(get_session)):
    try:
        # Only failed attempts count, so a bulk rollout from behind one NAT address is not throttled,
        # while guessing tokens from one address is (tokens are also long and random).
        fail_key = f"agent-enroll-fail:{client_ip(request)}"
        limiter.check(fail_key, 20, 300, record=False)
        await _https_guard(request, db)
        agent, credential = await endpoint.enroll(db, body.get("token"), body, client_ip(request))
        out = {"agent_uuid": agent.uuid, "credential": credential, **(await _directives(db, agent, None))}
        await db.commit()
        return out
    except AgentError as e:
        await db.commit()  # keep the refusal event
        limiter.check(fail_key, 1 << 30, 300)  # record the failure
        return _err(e)


@agent_router.post("/heartbeat")
async def agent_heartbeat(request: Request, body: dict = Body(...), db: AsyncSession = Depends(get_session)):
    try:
        agent = await _agent(request, db)
        await endpoint.heartbeat(db, agent, body, client_ip(request))
        out = await _directives(db, agent, body.get("config_hash"))
        await db.commit()
        return out
    except AgentError as e:
        return _err(e)


@agent_router.post("/inventory")
async def agent_inventory(request: Request, body: dict = Body(...), db: AsyncSession = Depends(get_session)):
    try:
        agent = await _agent(request, db)
        await endpoint.apply_inventory(db, agent, body)
        await db.commit()
        return {"ok": True, "device_id": agent.device_id}
    except AgentError as e:
        return _err(e)


@agent_router.post("/telemetry")
async def agent_telemetry(request: Request, body: dict = Body(...), db: AsyncSession = Depends(get_session)):
    try:
        agent = await _agent(request, db)
        res = await endpoint.ingest(db, agent, body)
        await db.commit()
        return res
    except AgentError as e:
        return _err(e)


@agent_router.post("/rotate")
async def agent_rotate(request: Request, db: AsyncSession = Depends(get_session)):
    """Issue a new credential. The previous one stays valid for a short grace period so a lost response is harmless."""
    try:
        agent = await _agent(request, db)
        credential = await endpoint.rotate_credential(db, agent)
        if agent.config_override and agent.config_override.get("_force_rotation"):
            agent.config_override = {k: v for k, v in agent.config_override.items() if k != "_force_rotation"}
        await db.commit()
        return {"credential": credential, "grace_s": int(endpoint.CREDENTIAL_GRACE.total_seconds())}
    except AgentError as e:
        return _err(e)


@agent_router.get("/config")
async def agent_get_config(request: Request, db: AsyncSession = Depends(get_session)):
    try:
        agent = await _agent(request, db)
        return await endpoint.agent_config(db, agent)
    except AgentError as e:
        return _err(e)


@agent_router.get("/download/{name}")
async def agent_download(name: str, request: Request, db: AsyncSession = Depends(get_session)):
    """Release files for self-update. The agent verifies the signed manifest and the file's SHA-256 before using it."""
    try:
        await _agent(request, db)
    except AgentError as e:
        return _err(e)
    return _release_file(name)


# =========================================================================== releases / signed updates
def _releases() -> list[dict]:
    """Release manifests in NEXTRACE_AGENT_RELEASES: <version>/manifest.json + manifest.sig (Ed25519, signed offline)."""
    out = []
    if not RELEASES_DIR.is_dir():
        return out
    for d in sorted(RELEASES_DIR.iterdir()):
        mf, sig = d / "manifest.json", d / "manifest.sig"
        if not (d.is_dir() and mf.is_file()):
            continue
        try:
            manifest = json.loads(mf.read_text())
        except (OSError, ValueError):
            continue
        out.append({"dir": d.name, "manifest": manifest, "manifest_raw": mf.read_text(), "signature": sig.read_text().strip() if sig.is_file() else None})
    return out


def _release_file(name: str) -> FileResponse:
    if not SAFE_NAME.fullmatch(name):
        raise HTTPException(404, "Not found")
    for rel in _releases():
        p = RELEASES_DIR / rel["dir"] / name
        if p.is_file():
            return FileResponse(p, filename=name, media_type="application/octet-stream")
    flat = RELEASES_DIR / name
    if flat.is_file():
        return FileResponse(flat, filename=name, media_type="application/octet-stream")
    raise HTTPException(404, "Not found")


def _semver(v: str | None) -> tuple[int, int, int]:
    m = re.match(r"v?(\d+)\.(\d+)\.(\d+)", v or "")
    return tuple(int(x) for x in m.groups()) if m else (0, 0, 0)  # type: ignore[return-value]


async def _update_offer(db: AsyncSession, agent: EndpointAgent) -> dict | None:
    """Offer a signed release: the pinned/target version, or (target empty) the newest signed release newer than the agent.

    The agent verifies the Ed25519 signature itself and refuses downgrades, so the server cannot push unsigned code.
    """
    cfg = await get_section(db, "agents")
    if not cfg["updates_enabled"]:
        return None
    target = (agent.config_override or {}).get("_target_version") or cfg["target_version"]
    candidates = []
    for rel in _releases():
        m = rel["manifest"]
        v = m.get("version")
        if not rel["signature"] or not v or (target and v != target) or v == agent.agent_version:
            continue
        if not target and _semver(v) <= _semver(agent.agent_version):
            continue
        if any(f.get("platform") == agent.platform and f.get("arch") == (agent.arch or "amd64") and f.get("kind") == "binary" for f in m.get("files", [])):
            candidates.append((_semver(v), v, rel))
    if not candidates:
        return None
    _, v, rel = max(candidates, key=lambda c: c[0])
    return {"version": v, "manifest": rel["manifest_raw"], "signature": rel["signature"]}
    for rel in _releases():
        m = rel["manifest"]
        if m.get("version") != target or not rel["signature"]:
            continue
        for f in m.get("files", []):
            if f.get("platform") == agent.platform and f.get("arch") == (agent.arch or "amd64") and f.get("kind") == "binary":
                return {"version": target, "manifest": rel["manifest_raw"], "signature": rel["signature"]}
    return None


# =========================================================================== management API
def _status(a: EndpointAgent, offline_after: int, now: datetime) -> str:
    if a.status == "revoked":
        return "revoked"
    if not a.last_heartbeat:
        return "pending"
    return "online" if (now - a.last_heartbeat).total_seconds() <= offline_after else "offline"


def _agent_dict(a: EndpointAgent, offline_after: int, now: datetime) -> dict:
    d = to_dict(a, exclude={"credential_hash", "prev_credential_hash", "machine_id", "config_override"})
    d["state"] = _status(a, offline_after, now)
    d["config_override"] = {k: v for k, v in (a.config_override or {}).items() if not k.startswith("_")}
    d["pending_rotation"] = bool((a.config_override or {}).get("_force_rotation"))
    d["target_version"] = (a.config_override or {}).get("_target_version")
    return d


@router.get("")
async def list_agents(state: str | None = None, platform: str | None = None, _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    cfg = await get_section(db, "agents")
    now = datetime.now(timezone.utc)
    rows = [_agent_dict(a, cfg["offline_after_s"], now) for a in (await db.execute(select(EndpointAgent).order_by(EndpointAgent.hostname))).scalars()]
    if state:
        rows = [r for r in rows if r["state"] == state]
    if platform:
        rows = [r for r in rows if r["platform"] == platform]
    return rows


@router.get("/summary")
async def agents_summary(_: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    cfg = await get_section(db, "agents")
    now = datetime.now(timezone.utc)
    agents = [_agent_dict(a, cfg["offline_after_s"], now) for a in (await db.execute(select(EndpointAgent))).scalars()]
    active = [a for a in agents if a["state"] != "revoked"]
    versions: dict[str, int] = {}
    for a in active:
        versions[a["agent_version"] or "unknown"] = versions.get(a["agent_version"] or "unknown", 0) + 1
    return {
        "total": len(active), "online": sum(a["state"] == "online" for a in active), "offline": sum(a["state"] == "offline" for a in active),
        "pending": sum(a["state"] == "pending" for a in active), "revoked": sum(a["state"] == "revoked" for a in agents),
        "windows": sum(a["platform"] == "windows" for a in active), "linux": sum(a["platform"] == "linux" for a in active),
        "versions": versions, "last_heartbeat": max((a["last_heartbeat"] for a in active if a["last_heartbeat"]), default=None),
        "last_metrics": max((a["last_metrics_at"] for a in active if a["last_metrics_at"]), default=None),
        "require_https": cfg["require_https"], "updates_enabled": cfg["updates_enabled"], "target_version": cfg["target_version"],
    }


@router.get("/tokens")
async def list_tokens(_: User = Depends(require_admin), db: AsyncSession = Depends(get_session)):
    now = datetime.now(timezone.utc)
    rows = (await db.execute(select(EndpointEnrollmentToken).order_by(EndpointEnrollmentToken.created_at.desc()).limit(200))).scalars().all()
    return [{**to_dict(t, exclude={"token_hash"}), "state": endpoint.token_state(t, now)} for t in rows]


@router.post("/tokens")
async def create_token(request: Request, body: dict = Body(default={}), user: User = Depends(require_admin), db: AsyncSession = Depends(get_session)):
    try:
        row, token = await endpoint.create_token(db, body.get("label"), body.get("ttl_hours"), int(body.get("max_uses") or 1), user.username)
    except (ValueError, TypeError) as e:
        raise HTTPException(400, str(e))
    await audit(db, "agent_token_created", user, row.prefix, {"label": row.label, "max_uses": row.max_uses}, request)
    await db.commit()
    return {**to_dict(row, exclude={"token_hash"}), "token": token, "state": "active",
            "note": "Copy this token now: NexTrace stores only a hash and cannot show it again."}


@router.delete("/tokens/{token_id}")
async def revoke_token(token_id: int, request: Request, user: User = Depends(require_admin), db: AsyncSession = Depends(get_session)):
    t = await db.get(EndpointEnrollmentToken, token_id)
    if t is None:
        raise HTTPException(404, "Token not found")
    if not t.revoked_at:
        t.revoked_at = datetime.now(timezone.utc)
        await endpoint.log_event(db, None, "token_revoked", f"Enrollment token {t.prefix}… revoked by {user.username}", user.username)
        await audit(db, "agent_token_revoked", user, t.prefix, None, request)
    await db.commit()
    return {"ok": True}


@router.get("/releases")
async def list_releases(_: User = Depends(require_viewer)):
    """Installers and update packages placed in the releases directory (see docs/ENDPOINT_AGENT.md)."""
    files = []
    if RELEASES_DIR.is_dir():
        for p in sorted(RELEASES_DIR.rglob("*")):
            if p.is_file() and SAFE_NAME.fullmatch(p.name) and p.suffix in (".msi", ".deb", ".exe", ".gz", ".zip", ""):
                files.append({"name": p.name, "size": p.stat().st_size, "release": p.parent.name if p.parent != RELEASES_DIR else None,
                              "modified": datetime.fromtimestamp(p.stat().st_mtime, timezone.utc)})
    return {"directory": str(RELEASES_DIR), "files": files,
            "manifests": [{"dir": r["dir"], "version": r["manifest"].get("version"), "signed": bool(r["signature"])} for r in _releases()]}


@router.get("/releases/{name}")
async def download_release(name: str, _: User = Depends(require_viewer)):
    return _release_file(name)


@router.get("/{agent_id}")
async def get_agent(agent_id: int, _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    a = await db.get(EndpointAgent, agent_id)
    if a is None:
        raise HTTPException(404, "Agent not found")
    cfg = await get_section(db, "agents")
    now = datetime.now(timezone.utc)
    ifaces = (await db.execute(select(EndpointInterface).where(EndpointInterface.agent_id == a.id).order_by(EndpointInterface.counted.desc(), EndpointInterface.name))).scalars().all()
    events = (await db.execute(select(EndpointAgentEvent).where(EndpointAgentEvent.agent_id == a.id).order_by(EndpointAgentEvent.ts.desc()).limit(100))).scalars().all()
    latest = (await db.execute(text("""SELECT interface, rx_bytes * 8 / interval_s, tx_bytes * 8 / interval_s, ts FROM endpoint_traffic_samples
                                       WHERE agent_id = :a AND ts = (SELECT max(ts) FROM endpoint_traffic_samples WHERE agent_id = :a)"""), {"a": a.id})).all()
    rates = {r[0]: {"rx_bps": r[1], "tx_bps": r[2], "ts": r[3]} for r in latest}
    return {**_agent_dict(a, cfg["offline_after_s"], now), "config": await endpoint.agent_config(db, a),
            "interfaces": [{**to_dict(i), "rate": rates.get(i.name)} for i in ifaces], "events": [to_dict(e) for e in events]}


@router.patch("/{agent_id}")
async def update_agent(agent_id: int, request: Request, body: dict = Body(...), user: User = Depends(require_admin), db: AsyncSession = Depends(get_session)):
    """Per-agent settings: config overrides, a manual Device Inventory link, a pinned target version."""
    a = await db.get(EndpointAgent, agent_id)
    if a is None:
        raise HTTPException(404, "Agent not found")
    ov = dict(a.config_override or {})
    if "config_override" in body:
        from ..services.settings_store import validate_section

        try:
            clean = validate_section("agents", {k: v for k, v in (body["config_override"] or {}).items() if k in endpoint.AGENT_CONFIG_KEYS})
        except ValueError as e:
            raise HTTPException(400, str(e))
        ov = {k: v for k, v in ov.items() if k.startswith("_")} | clean
    if "target_version" in body:
        tv = body["target_version"]
        if tv and not re.fullmatch(r"\d+\.\d+\.\d+([-+][0-9A-Za-z.-]{1,32})?", str(tv)):
            raise HTTPException(400, "target_version must look like 1.0.1")
        ov.pop("_target_version", None)
        if tv:
            ov["_target_version"] = str(tv)
    if "device_id" in body:
        from ..models import Device

        did = body["device_id"]
        if did is not None and await db.get(Device, int(did)) is None:
            raise HTTPException(400, "Device not found")
        a.device_id = int(did) if did is not None else None
        await endpoint.log_event(db, a, "device_linked", f"{a.hostname} manually linked to device #{did} by {user.username}", user.username)
    a.config_override = ov or None
    await audit(db, "agent_updated", user, a.uuid, {k: str(v) for k, v in body.items()}, request)
    await db.commit()
    return {"ok": True}


@router.post("/{agent_id}/revoke")
async def revoke_agent(agent_id: int, request: Request, body: dict = Body(default={}), user: User = Depends(require_admin), db: AsyncSession = Depends(get_session)):
    a = await db.get(EndpointAgent, agent_id)
    if a is None:
        raise HTTPException(404, "Agent not found")
    await endpoint.revoke(db, a, user.username, body.get("reason"))
    await audit(db, "agent_revoked", user, a.uuid, {"hostname": a.hostname, "reason": body.get("reason")}, request)
    await db.commit()
    return {"ok": True}


@router.post("/{agent_id}/rotate")
async def force_rotation(agent_id: int, request: Request, user: User = Depends(require_admin), db: AsyncSession = Depends(get_session)):
    a = await db.get(EndpointAgent, agent_id)
    if a is None or a.status != "active":
        raise HTTPException(404, "Active agent not found")
    a.config_override = {**(a.config_override or {}), "_force_rotation": True}
    await endpoint.log_event(db, a, "rotation_requested", f"Credential rotation requested by {user.username}", user.username)
    await audit(db, "agent_rotation_requested", user, a.uuid, None, request)
    await db.commit()
    return {"ok": True, "note": "The agent rotates its credential at its next heartbeat."}


@router.delete("/{agent_id}")
async def delete_agent(agent_id: int, request: Request, user: User = Depends(require_admin), db: AsyncSession = Depends(get_session)):
    """Only revoked agents can be deleted; their telemetry ages out through retention."""
    a = await db.get(EndpointAgent, agent_id)
    if a is None:
        raise HTTPException(404, "Agent not found")
    if a.status != "revoked":
        raise HTTPException(400, "Revoke the agent before deleting it")
    await endpoint.log_event(db, None, "deleted", f"Agent {a.hostname} ({a.uuid}) deleted by {user.username}", user.username, uuid=a.uuid)
    await audit(db, "agent_deleted", user, a.uuid, {"hostname": a.hostname}, request)
    await db.delete(a)
    await db.commit()
    return {"ok": True}


@router.get("/{agent_id}/events")
async def agent_events(agent_id: int, limit: int = Query(200, le=1000), _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    rows = (await db.execute(select(EndpointAgentEvent).where(EndpointAgentEvent.agent_id == agent_id).order_by(EndpointAgentEvent.ts.desc()).limit(limit))).scalars().all()
    return [to_dict(e) for e in rows]
