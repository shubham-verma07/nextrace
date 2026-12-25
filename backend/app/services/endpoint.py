"""Endpoint agent back end: enrolment, credentials, identity matching, telemetry ingestion and rollups.

Measurement model (see docs/ENDPOINT_AGENT.md):
  * The agent computes byte/packet *deltas* from the OS interface counters, handling counter resets,
    reboots and interface changes locally, and reports them per interval. Only interfaces inside the
    measurement boundary (physical uplinks: Ethernet, Wi-Fi, cellular) have ``counted = true``; loopback,
    container/VM bridges and VPN tunnels are reported but never added to the endpoint total, so tunnelled
    traffic is not double counted.
  * Traffic categories (internet/lan/vpn/localhost/multicast/unclassified) are computed on the agent from
    its routing table. ``unclassified`` is the part of the counted total the agent could not attribute, so the
    categories reconcile with the total by construction.
  * Application traffic is reported per process with its collection source and confidence. It is never added
    to interface totals.
Nothing here estimates traffic: every number stored was measured by an agent.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import logging
import re
import secrets
import uuid as uuidlib
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, func, select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import (
    Device, DeviceHistory, EndpointAgent, EndpointAgentEvent, EndpointAppTraffic, EndpointCategorySample,
    EndpointEnrollmentToken, EndpointIngestBatch, EndpointInterface, EndpointRollupDirty, EndpointTrafficSample, IPHistory,
)
from ..security import secret_key
from .alerting import emit_event
from .identity import describe_mac, usable_mac
from .settings_store import get_section

log = logging.getLogger("nextrace.endpoint")

CATEGORIES = ("internet", "lan", "vpn", "localhost", "multicast", "unclassified")
IF_TYPES = {"ethernet", "wifi", "vpn", "virtual", "loopback", "cellular", "other"}
PROTOCOLS = {"tcp", "udp", "other"}
APP_SOURCES = {"ebpf", "sock_diag", "estats", "etw", "unattributed"}
CONFIDENCE = {"high", "medium", "low", "none"}
MAX_SAMPLES_PER_BATCH = 2000
MAX_ROWS_PER_SAMPLE = 400
CREDENTIAL_GRACE = timedelta(minutes=15)  # old credential keeps working this long after a rotation
PARTITIONED = ("endpoint_traffic_samples", "endpoint_category_samples", "endpoint_app_traffic")


class AgentError(Exception):
    def __init__(self, status: int, message: str, revoked: bool = False):
        super().__init__(message)
        self.status, self.message, self.revoked = status, message, revoked


# --------------------------------------------------------------------------- secrets
def hash_secret(value: str) -> str:
    return hashlib.sha256(f"{secret_key()}:agent:{value}".encode()).hexdigest()


def new_token() -> str:
    return "ntenr_" + secrets.token_urlsafe(24)


def new_credential() -> str:
    return "ntag_" + secrets.token_urlsafe(32)


async def log_event(db: AsyncSession, agent: EndpointAgent | None, kind: str, message: str, actor: str | None = None,
                    details: dict | None = None, uuid: str | None = None) -> None:
    db.add(EndpointAgentEvent(agent_id=agent.id if agent else None, agent_uuid=agent.uuid if agent else uuid, kind=kind,
                              message=message[:500], actor=actor, details=details))


async def create_token(db: AsyncSession, label: str | None, ttl_hours: int | None, max_uses: int, actor: str) -> tuple[EndpointEnrollmentToken, str]:
    cfg = await get_section(db, "agents")
    ttl = int(ttl_hours or cfg["token_ttl_hours"])
    if not 1 <= ttl <= 720:
        raise ValueError("Token lifetime must be between 1 and 720 hours")
    if not 1 <= max_uses <= 100:
        raise ValueError("A token can be used by 1 to 100 agents")
    token = new_token()
    row = EndpointEnrollmentToken(token_hash=hash_secret(token), prefix=token[:12], label=(label or "")[:128] or None, created_by=actor,
                                  expires_at=datetime.now(timezone.utc) + timedelta(hours=ttl), max_uses=max_uses, uses=0)
    db.add(row)
    await db.flush()
    await log_event(db, None, "token_created", f"Enrollment token {row.prefix}… created ({max_uses} use(s), {ttl} h)", actor)
    return row, token


def token_state(t: EndpointEnrollmentToken, now: datetime | None = None) -> str:
    now = now or datetime.now(timezone.utc)
    if t.revoked_at:
        return "revoked"
    if t.uses >= t.max_uses:
        return "used"
    if t.expires_at <= now:
        return "expired"
    return "active"


# --------------------------------------------------------------------------- payload validation
def _s(v, n: int) -> str | None:
    if v is None:
        return None
    v = str(v).strip()
    return v[:n] or None


def _ip(v) -> str | None:
    try:
        return str(ipaddress.ip_address(str(v).split("%")[0])) if v else None
    except ValueError:
        return None


def _int(v, lo: int = 0, hi: int = 2**63 - 1) -> int:
    try:
        i = int(v)
    except (TypeError, ValueError):
        return 0
    return max(lo, min(hi, i))


def _ts(v) -> datetime | None:
    try:
        if isinstance(v, (int, float)):
            return datetime.fromtimestamp(float(v), timezone.utc)
        d = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def validate_uuid(v) -> str:
    try:
        return str(uuidlib.UUID(str(v)))
    except (ValueError, TypeError) as e:
        raise AgentError(400, "agent_uuid must be a UUID") from e


# --------------------------------------------------------------------------- enrolment and auth
async def enroll(db: AsyncSession, token: str, payload: dict, source_ip: str | None) -> tuple[EndpointAgent, str]:
    now = datetime.now(timezone.utc)
    if not token or not isinstance(token, str) or len(token) > 200:
        raise AgentError(401, "Invalid enrollment token")
    row = (await db.execute(select(EndpointEnrollmentToken).where(EndpointEnrollmentToken.token_hash == hash_secret(token))
                            .with_for_update())).scalar_one_or_none()
    if row is None or token_state(row, now) != "active":
        state = token_state(row, now) if row else "unknown"
        await log_event(db, None, "enroll_refused", f"Enrollment refused from {source_ip}: token {state}", details={"source_ip": source_ip})
        raise AgentError(401, f"Enrollment token is {state}" if row else "Invalid enrollment token")
    agent_uuid = validate_uuid(payload.get("agent_uuid"))
    platform = str(payload.get("platform") or "").lower()
    if platform not in ("windows", "linux"):
        raise AgentError(400, "platform must be windows or linux")
    hostname = _s(payload.get("hostname"), 255)
    if not hostname:
        raise AgentError(400, "hostname is required")
    agent = (await db.execute(select(EndpointAgent).where(EndpointAgent.uuid == agent_uuid))).scalar_one_or_none()
    re_enroll = agent is not None
    if agent is None:
        agent = EndpointAgent(uuid=agent_uuid, hostname=hostname, platform=platform)
        db.add(agent)
    elif agent.status == "revoked":
        agent.revoked_at = agent.revoked_by = agent.revoke_reason = None
    credential = new_credential()
    agent.hostname, agent.platform, agent.status = hostname, platform, "active"
    agent.os_name, agent.os_version = _s(payload.get("os_name"), 128), _s(payload.get("os_version"), 128)
    agent.arch, agent.agent_version = _s(payload.get("arch"), 16), _s(payload.get("agent_version"), 32)
    mid = _s(payload.get("machine_id_hash"), 64)
    agent.machine_id = mid if mid and re.fullmatch(r"[0-9a-f]{64}", mid) else None
    agent.credential_hash, agent.prev_credential_hash, agent.prev_credential_until = hash_secret(credential), None, None
    agent.credential_issued_at, agent.enrollment_token_id, agent.last_source_ip = now, row.id, source_ip
    agent.capabilities = payload.get("capabilities") if isinstance(payload.get("capabilities"), dict) else None
    row.uses += 1
    row.last_used_at = now
    await db.flush()
    await log_event(db, agent, "re_enrolled" if re_enroll else "enrolled",
                    f"{hostname} ({platform}) {'re-' if re_enroll else ''}enrolled with token {row.prefix}… from {source_ip}",
                    details={"source_ip": source_ip, "agent_version": agent.agent_version})
    if isinstance(payload.get("inventory"), dict):
        await apply_inventory(db, agent, payload["inventory"])
    return agent, credential


async def authenticate(db: AsyncSession, agent_uuid: str | None, credential: str | None) -> EndpointAgent:
    if not agent_uuid or not credential:
        raise AgentError(401, "Agent credentials required")
    try:
        agent_uuid = str(uuidlib.UUID(agent_uuid))
    except ValueError as e:
        raise AgentError(401, "Unknown agent") from e
    agent = (await db.execute(select(EndpointAgent).where(EndpointAgent.uuid == agent_uuid))).scalar_one_or_none()
    if agent is None:
        raise AgentError(401, "Unknown agent")
    if agent.status == "revoked":
        # Revocation wipes the credential hashes, so tell the agent explicitly (it then stops for good)
        # instead of answering "invalid credential", which an agent would keep retrying.
        raise AgentError(403, "This agent has been revoked", revoked=True)
    h = hash_secret(credential)
    ok = bool(agent.credential_hash) and hmac.compare_digest(h, agent.credential_hash)
    if not ok and agent.prev_credential_hash and agent.prev_credential_until and agent.prev_credential_until > datetime.now(timezone.utc):
        ok = hmac.compare_digest(h, agent.prev_credential_hash)
    if not ok:
        raise AgentError(401, "Invalid agent credential")
    return agent


async def rotate_credential(db: AsyncSession, agent: EndpointAgent, actor: str = "agent") -> str:
    credential = new_credential()
    now = datetime.now(timezone.utc)
    agent.prev_credential_hash, agent.prev_credential_until = agent.credential_hash, now + CREDENTIAL_GRACE
    agent.credential_hash, agent.credential_issued_at = hash_secret(credential), now
    await log_event(db, agent, "credential_rotated", f"Credential rotated for {agent.hostname}", actor)
    return credential


async def needs_rotation(db: AsyncSession, agent: EndpointAgent) -> bool:
    cfg = await get_section(db, "agents")
    if (agent.config_override or {}).get("_force_rotation"):
        return True
    issued = agent.credential_issued_at or agent.enrolled_at
    return bool(issued) and datetime.now(timezone.utc) - issued > timedelta(days=int(cfg["credential_rotation_days"]))


async def revoke(db: AsyncSession, agent: EndpointAgent, actor: str, reason: str | None) -> None:
    agent.status, agent.revoked_at, agent.revoked_by = "revoked", datetime.now(timezone.utc), actor
    agent.revoke_reason = (reason or "")[:255] or None
    agent.credential_hash = agent.prev_credential_hash = None  # a revoked credential can never be used again
    await log_event(db, agent, "revoked", f"{agent.hostname} revoked by {actor}" + (f": {reason}" if reason else ""), actor)


# --------------------------------------------------------------------------- configuration
AGENT_CONFIG_KEYS = ("interface_interval_s", "app_interval_s", "heartbeat_interval_s", "inventory_interval_s", "process_interval_s",
                     "upload_interval_s", "idle_upload_interval_s", "idle_threshold_bps", "buffer_max_mb", "collect_apps", "lan_subnets")


async def agent_config(db: AsyncSession, agent: EndpointAgent) -> dict:
    cfg = await get_section(db, "agents")
    out = {k: cfg[k] for k in AGENT_CONFIG_KEYS}
    out.update({k: v for k, v in (agent.config_override or {}).items() if k in AGENT_CONFIG_KEYS})
    out["hash"] = hashlib.sha256(json.dumps(out, sort_keys=True).encode()).hexdigest()[:16]
    return out


# --------------------------------------------------------------------------- inventory + identity
def _primary_mac(interfaces: list[dict]) -> str | None:
    """The MAC of the default-route physical interface, else of any physical interface, never a randomized one."""
    ranked = sorted(interfaces, key=lambda i: (not i.get("is_default_route"), i.get("if_type") not in ("ethernet", "wifi", "cellular")))
    for i in ranked:
        info = describe_mac(i.get("mac"))
        if info.reliable and i.get("if_type") in ("ethernet", "wifi", "cellular"):
            return info.mac
    return None


async def apply_inventory(db: AsyncSession, agent: EndpointAgent, inv: dict) -> None:
    now = datetime.now(timezone.utc)
    ifaces_in = inv.get("interfaces") if isinstance(inv.get("interfaces"), list) else []
    clean: list[dict] = []
    for i in ifaces_in[:64]:
        if not isinstance(i, dict) or not _s(i.get("name"), 128):
            continue
        t = str(i.get("if_type") or "other").lower()
        clean.append({
            "name": _s(i.get("name"), 128), "description": _s(i.get("description"), 255), "mac": usable_mac(i.get("mac")),
            "if_type": t if t in IF_TYPES else "other", "counted": bool(i.get("counted")), "state": _s(i.get("state"), 16),
            "speed_mbps": _int(i.get("speed_mbps"), 0, 10_000_000) or None, "mtu": _int(i.get("mtu"), 0, 1_000_000) or None,
            "addresses": [a for a in (i.get("addresses") or [])[:32] if isinstance(a, str) and len(a) <= 64],
            "is_default_route": bool(i.get("is_default_route")),
        })
    existing = {x.name: x for x in (await db.execute(select(EndpointInterface).where(EndpointInterface.agent_id == agent.id))).scalars()}
    for c in clean:
        row = existing.pop(c["name"], None)
        if row is None:
            row = EndpointInterface(agent_id=agent.id, name=c["name"])
            db.add(row)
        for k, v in c.items():
            setattr(row, k, v)
        row.updated_at = now
    for gone in existing.values():
        gone.state, gone.updated_at = "absent", now  # kept for history; it may come back (USB Wi-Fi, docked NIC)
    agent.hostname = _s(inv.get("hostname"), 255) or agent.hostname
    agent.os_name = _s(inv.get("os_name"), 128) or agent.os_name
    agent.os_version = _s(inv.get("os_version"), 128) or agent.os_version
    agent.primary_ip = _ip(inv.get("primary_ip")) or agent.primary_ip
    agent.primary_mac = _primary_mac(clean) or agent.primary_mac
    agent.inventory = {
        "routes": [r for r in (inv.get("routes") or [])[:256] if isinstance(r, dict)],
        "vpn_interfaces": [c["name"] for c in clean if c["if_type"] == "vpn"],
        "boundary": {"counted": [c["name"] for c in clean if c["counted"]], "excluded": [c["name"] for c in clean if not c["counted"]]},
        "collectors": inv.get("collectors") if isinstance(inv.get("collectors"), dict) else None,
    }
    agent.last_inventory_at = now
    await link_device(db, agent)


async def link_device(db: AsyncSession, agent: EndpointAgent) -> Device | None:
    """Attach the agent to one Device Inventory record without creating duplicates.

    Order: the device already linked -> the device of a revoked earlier agent with the same machine id (reinstall)
    -> a device with the agent's verified (non-randomized) MAC -> a temporary
    IP-only identity discovered at the agent's address (upgraded with the MAC) -> a new device. Hostname or
    vendor alone never links records.
    """
    dev: Device | None = await db.get(Device, agent.device_id) if agent.device_id else None
    how = "linked"
    if dev is None and agent.machine_id:
        # A reinstall or re-enrollment of the same OS installation: reuse the device of its earlier (revoked) agent.
        prev = (await db.execute(select(EndpointAgent).where(EndpointAgent.machine_id == agent.machine_id, EndpointAgent.id != agent.id,
                                                             EndpointAgent.device_id.is_not(None), EndpointAgent.status == "revoked")
                                 .order_by(EndpointAgent.id.desc()))).scalars().first()
        if prev is not None:
            dev, how = await db.get(Device, prev.device_id), "re-enrolled on the same machine"
    if dev is None and agent.primary_mac:
        dev = (await db.execute(select(Device).where(Device.mac == agent.primary_mac).order_by(Device.id))).scalars().first()
        how = "matched by MAC"
    if dev is None and agent.primary_ip:
        cand = (await db.execute(select(Device).where(Device.ip == agent.primary_ip, Device.mac.is_(None)))).scalars().first()
        if cand is not None and cand.origin == "discovery":
            dev, how = cand, "temporary IP identity upgraded"
    if dev is not None:
        other = (await db.execute(select(EndpointAgent).where(EndpointAgent.device_id == dev.id, EndpointAgent.id != agent.id,
                                                              EndpointAgent.status == "active"))).scalars().first()
        if other is not None:
            # Two agents claiming one device (cloned disk image, shared docking NIC): keep both agents, link neither silently.
            await log_event(db, agent, "identity_conflict",
                            f"{agent.hostname} reports the identity of device #{dev.id}, already linked to agent {other.hostname}; not linked automatically",
                            details={"device_id": dev.id, "other_agent": other.uuid})
            agent.device_id = None
            return None
    created = False
    if dev is None:
        dev = Device(name=agent.hostname, ip=agent.primary_ip, mac=agent.primary_mac, origin="agent", identity_source="mac" if agent.primary_mac else "agent",
                     device_type="server" if "server" in (agent.os_name or "").lower() else "workstation", type_confidence=90, type_source="endpoint agent",
                     monitor_enabled=False, discovery_tracked=True, status="unknown", first_seen=datetime.now(timezone.utc))
        db.add(dev)
        await db.flush()
        created = True
        how = "created"
    if agent.device_id != dev.id:
        agent.device_id = dev.id
        await log_event(db, agent, "device_linked", f"{agent.hostname} {how}: device #{dev.id} {dev.name}", details={"device_id": dev.id})
    # enrich without overwriting user-maintained fields
    if not dev.mac and agent.primary_mac:
        dev.mac, dev.identity_source = agent.primary_mac, "mac"
        db.add(DeviceHistory(device_id=dev.id, field="mac", old_value=None, new_value=agent.primary_mac, actor="agent"))
    if agent.hostname and dev.hostname != agent.hostname:
        if dev.hostname and not created:
            db.add(DeviceHistory(device_id=dev.id, field="hostname", old_value=dev.hostname, new_value=agent.hostname, actor="agent"))
        dev.hostname = agent.hostname
    if not dev.type_locked:
        dev.os_family = agent.platform
        dev.os_name, dev.os_version, dev.os_source, dev.os_confidence = agent.os_name, agent.os_version, "endpoint agent", 100
    if agent.primary_ip and dev.ip != agent.primary_ip:
        old = dev.ip
        dev.ip = agent.primary_ip
        if old and not created:
            db.add(DeviceHistory(device_id=dev.id, field="ip", old_value=old, new_value=agent.primary_ip, actor="agent"))
            db.add(IPHistory(ip=agent.primary_ip, change="ip_changed", old_value=old, new_value=agent.primary_ip, mac=dev.mac, device_id=dev.id,
                             source="agent", details={"from": old, "to": agent.primary_ip, "device": dev.name, "agent": agent.uuid}))
            await emit_event(db, "ip_changed", f"{dev.name} moved from {old} to {agent.primary_ip} (reported by its endpoint agent)", "info",
                             device_id=dev.id, details={"old_ip": old, "new_ip": agent.primary_ip, "mac": dev.mac, "source": "agent"})
    srcs = set(dev.discovery_sources or [])
    if "agent" not in srcs:
        dev.discovery_sources = sorted(srcs | {"agent"})
    return dev


# --------------------------------------------------------------------------- heartbeat
async def heartbeat(db: AsyncSession, agent: EndpointAgent, body: dict, source_ip: str | None) -> None:
    now = datetime.now(timezone.utc)
    agent.last_heartbeat, agent.last_source_ip = now, source_ip
    agent.agent_version = _s(body.get("agent_version"), 32) or agent.agent_version
    if isinstance(body.get("health"), dict):
        h = body["health"]
        agent.health = {k: h[k] for k in list(h)[:40] if isinstance(k, str)}
        agent.health["received_at"] = now.isoformat()
    if isinstance(body.get("capabilities"), dict):
        agent.capabilities = body["capabilities"]
    if isinstance(body.get("update_status"), dict):
        agent.update_status = body["update_status"]
    ip = _ip(body.get("primary_ip"))
    if ip and ip != agent.primary_ip:
        agent.primary_ip = ip
        await link_device(db, agent)
    if agent.device_id:
        dev = await db.get(Device, agent.device_id)
        if dev is not None and not dev.inventory_only:
            if dev.status != "online":
                dev.status_changed_at = now
            dev.status, dev.last_seen = "online", now


# --------------------------------------------------------------------------- telemetry
def _clean_category(v) -> str:
    v = str(v or "").lower()
    return v if v in CATEGORIES else "unclassified"


async def ingest(db: AsyncSession, agent: EndpointAgent, body: dict) -> dict:
    """Store one telemetry batch. Idempotent: a batch id is accepted once; rows are keyed by (agent, ts, key)."""
    batch_id = _s(body.get("batch_id"), 64)
    if not batch_id or not re.fullmatch(r"[A-Za-z0-9_.:-]{8,64}", batch_id):
        raise AgentError(400, "batch_id is required (8-64 characters)")
    samples = body.get("samples")
    if not isinstance(samples, list):
        raise AgentError(400, "samples must be a list")
    if len(samples) > MAX_SAMPLES_PER_BATCH:
        raise AgentError(413, f"At most {MAX_SAMPLES_PER_BATCH} samples per batch")
    res = await db.execute(insert(EndpointIngestBatch).values(agent_id=agent.id, batch_id=batch_id, samples=len(samples))
                           .on_conflict_do_nothing().returning(EndpointIngestBatch.batch_id))
    if res.scalar_one_or_none() is None:
        return {"accepted": 0, "duplicate": True}
    now = datetime.now(timezone.utc)
    ret = await get_section(db, "retention")
    oldest = now - timedelta(days=int(ret["endpoint_raw_days"]))
    traffic, cats, apps = [], [], []
    rejected = 0
    newest: dict | None = None
    newest_ts: datetime | None = None
    min_ts: datetime | None = None
    for s in samples:
        if not isinstance(s, dict):
            rejected += 1
            continue
        ts = _ts(s.get("ts"))
        iv = s.get("interval_s")
        if ts is None or ts < oldest or ts > now + timedelta(minutes=5) or not isinstance(iv, (int, float)) or not 0.5 <= iv <= 3600:
            rejected += 1
            continue
        ts = ts.replace(microsecond=0)
        for i in (s.get("interfaces") or [])[:MAX_ROWS_PER_SAMPLE]:
            name = _s(i.get("name"), 128) if isinstance(i, dict) else None
            if not name:
                continue
            traffic.append(dict(ts=ts, agent_id=agent.id, interface=name, interval_s=float(iv), rx_bytes=_int(i.get("rx_bytes")),
                                tx_bytes=_int(i.get("tx_bytes")), rx_packets=_int(i.get("rx_packets")), tx_packets=_int(i.get("tx_packets")),
                                counted=bool(i.get("counted")), reset=bool(i.get("reset"))))
        seen_cat: set[str] = set()
        for c in (s.get("categories") or [])[:len(CATEGORIES)]:
            if not isinstance(c, dict):
                continue
            cat = _clean_category(c.get("category"))
            if cat in seen_cat:
                continue
            seen_cat.add(cat)
            cats.append(dict(ts=ts, agent_id=agent.id, category=cat, interval_s=float(iv), rx_bytes=_int(c.get("rx_bytes")), tx_bytes=_int(c.get("tx_bytes"))))
        seen_app: set[str] = set()
        for a in (s.get("apps") or [])[:MAX_ROWS_PER_SAMPLE]:
            if not isinstance(a, dict):
                continue
            name = _s(a.get("app_name"), 255) or "(unknown)"
            proto = str(a.get("protocol") or "other").lower()
            proto = proto if proto in PROTOCOLS else "other"
            cat = _clean_category(a.get("category"))
            pid = _int(a.get("pid"), 0, 2**31 - 1) or None
            start = _int(a.get("proc_start")) or None
            key = hashlib.sha1(f"{name}|{pid}|{start}|{proto}|{cat}".encode()).hexdigest()
            if key in seen_app:
                continue
            seen_app.add(key)
            src = str(a.get("source") or "unattributed").lower()
            conf = str(a.get("confidence") or "none").lower()
            apps.append(dict(ts=ts, agent_id=agent.id, app_key=key, interval_s=float(iv), app_name=name, exe_path=_s(a.get("exe_path"), 1024),
                             pid=pid, proc_start=start, protocol=proto, category=cat, rx_bytes=_int(a.get("rx_bytes")), tx_bytes=_int(a.get("tx_bytes")),
                             connections=_int(a.get("connections"), 0, 1_000_000), top_remote=_s(a.get("top_remote"), 80),
                             source=src if src in APP_SOURCES else "unattributed", confidence=conf if conf in CONFIDENCE else "none"))
        min_ts = ts if min_ts is None or ts < min_ts else min_ts
        if newest_ts is None or ts > newest_ts:
            newest_ts, newest = ts, s
    for model, rows in ((EndpointTrafficSample, traffic), (EndpointCategorySample, cats), (EndpointAppTraffic, apps)):
        for i in range(0, len(rows), 1000):
            await db.execute(insert(model).values(rows[i:i + 1000]).on_conflict_do_nothing())
    if min_ts is not None:
        stmt = insert(EndpointRollupDirty).values(agent_id=agent.id, since=min_ts, version=1)
        await db.execute(stmt.on_conflict_do_update(index_elements=["agent_id"], set_={
            "since": func.least(EndpointRollupDirty.since, stmt.excluded.since), "version": EndpointRollupDirty.version + 1}))
        agent.last_metrics_at = now
    if newest is not None and newest_ts is not None and now - newest_ts < timedelta(minutes=2):
        iv = float(newest["interval_s"])
        counted = [i for i in (newest.get("interfaces") or []) if isinstance(i, dict) and i.get("counted")]
        agent.current_rx_bps = sum(_int(i.get("rx_bytes")) for i in counted) * 8 / iv
        agent.current_tx_bps = sum(_int(i.get("tx_bytes")) for i in counted) * 8 / iv
    return {"accepted": len(samples) - rejected, "rejected": rejected, "duplicate": False,
            "rows": {"interfaces": len(traffic), "categories": len(cats), "apps": len(apps)}}


# --------------------------------------------------------------------------- rollups
GRAN = {"1m": "1 minute", "5m": "5 minutes", "1h": "1 hour", "1d": "1 day"}


def _bucket_sql(gran: str, col: str) -> str:
    if gran == "1m":
        return f"date_trunc('minute', {col})"
    if gran == "5m":
        return f"date_bin(interval '5 minutes', {col}, TIMESTAMPTZ '2000-01-01')"
    if gran == "1h":
        return f"date_trunc('hour', {col})"
    return f"(date_trunc('day', {col} AT TIME ZONE :tz) AT TIME ZONE :tz)"


USAGE_UPSERT = """ON CONFLICT (granularity, agent_id, scope, bucket) DO UPDATE SET rx_bytes=EXCLUDED.rx_bytes, tx_bytes=EXCLUDED.tx_bytes,
                  peak_rx_bps=EXCLUDED.peak_rx_bps, peak_tx_bps=EXCLUDED.peak_tx_bps, samples=EXCLUDED.samples"""
APP_UPSERT = """ON CONFLICT (granularity, agent_id, app_name, category, protocol, bucket) DO UPDATE SET rx_bytes=EXCLUDED.rx_bytes, tx_bytes=EXCLUDED.tx_bytes"""


async def rollup_agent(db: AsyncSession, agent_id: int, since: datetime, tz: str) -> None:
    """Recompute every rollup bucket that contains data at or after ``since`` (replace, never add: idempotent)."""
    p = {"a": agent_id, "tz": tz}
    p["s1"] = since.replace(second=0, microsecond=0)
    # 1m from raw. Total = counted (physical) interfaces summed per sample; peaks are per-sample rates.
    await db.execute(text(f"""
        INSERT INTO endpoint_usage_rollups (granularity, agent_id, scope, bucket, rx_bytes, tx_bytes, peak_rx_bps, peak_tx_bps, samples)
        SELECT '1m', :a, 'total', {_bucket_sql('1m', 'ts')}, sum(rx), sum(tx), max(rx * 8 / iv), max(tx * 8 / iv), count(*)
        FROM (SELECT ts, sum(rx_bytes) rx, sum(tx_bytes) tx, max(interval_s) iv FROM endpoint_traffic_samples
              WHERE agent_id = :a AND counted AND ts >= :s1 GROUP BY ts) s
        GROUP BY 4 {USAGE_UPSERT}"""), p)
    await db.execute(text(f"""
        INSERT INTO endpoint_usage_rollups (granularity, agent_id, scope, bucket, rx_bytes, tx_bytes, peak_rx_bps, peak_tx_bps, samples)
        SELECT '1m', :a, category, {_bucket_sql('1m', 'ts')}, sum(rx_bytes), sum(tx_bytes), max(rx_bytes * 8 / interval_s), max(tx_bytes * 8 / interval_s), count(*)
        FROM endpoint_category_samples WHERE agent_id = :a AND ts >= :s1 GROUP BY 3, 4 {USAGE_UPSERT}"""), p)
    await db.execute(text(f"""
        INSERT INTO endpoint_app_rollups (granularity, agent_id, app_name, category, protocol, bucket, rx_bytes, tx_bytes)
        SELECT '1m', :a, app_name, category, protocol, {_bucket_sql('1m', 'ts')}, sum(rx_bytes), sum(tx_bytes)
        FROM endpoint_app_traffic WHERE agent_id = :a AND ts >= :s1 GROUP BY 3, 4, 5, 6 {APP_UPSERT}"""), p)
    # coarser levels from the level below
    for gran, src, floor in (("5m", "1m", "5m"), ("1h", "5m", "1h"), ("1d", "1h", "1d")):
        p["sx"] = (await db.execute(text(f"SELECT {_bucket_sql(floor, 'CAST(:s1 AS timestamptz)')}"), p)).scalar()
        await db.execute(text(f"""
            INSERT INTO endpoint_usage_rollups (granularity, agent_id, scope, bucket, rx_bytes, tx_bytes, peak_rx_bps, peak_tx_bps, samples)
            SELECT '{gran}', :a, scope, {_bucket_sql(gran, 'bucket')}, sum(rx_bytes), sum(tx_bytes), max(peak_rx_bps), max(peak_tx_bps), sum(samples)
            FROM endpoint_usage_rollups WHERE granularity = '{src}' AND agent_id = :a AND bucket >= :sx GROUP BY 3, 4 {USAGE_UPSERT}"""), p)
        await db.execute(text(f"""
            INSERT INTO endpoint_app_rollups (granularity, agent_id, app_name, category, protocol, bucket, rx_bytes, tx_bytes)
            SELECT '{gran}', :a, app_name, category, protocol, {_bucket_sql(gran, 'bucket')}, sum(rx_bytes), sum(tx_bytes)
            FROM endpoint_app_rollups WHERE granularity = '{src}' AND agent_id = :a AND bucket >= :sx GROUP BY 3, 4, 5, 6 {APP_UPSERT}"""), p)


async def rollup(db: AsyncSession) -> int:
    cfg = await get_section(db, "agents")
    tz = cfg.get("report_timezone") or "UTC"
    dirty = (await db.execute(select(EndpointRollupDirty))).scalars().all()
    for d in dirty:
        since, version = d.since, d.version
        await rollup_agent(db, d.agent_id, since, tz)
        # clear only if no batch arrived while we were computing (it bumps the version)
        await db.execute(delete(EndpointRollupDirty).where(EndpointRollupDirty.agent_id == d.agent_id, EndpointRollupDirty.version == version))
    await db.commit()
    return len(dirty)


# --------------------------------------------------------------------------- status, partitions, retention
async def mark_offline(db: AsyncSession) -> int:
    """Agents without a heartbeat for ``offline_after_s`` are offline; their linked devices follow (events only, no alert storm)."""
    cfg = await get_section(db, "agents")
    cutoff = datetime.now(timezone.utc) - timedelta(seconds=int(cfg["offline_after_s"]))
    n = 0
    agents = (await db.execute(select(EndpointAgent).where(EndpointAgent.status == "active", EndpointAgent.last_heartbeat < cutoff,
                                                           EndpointAgent.device_id.is_not(None)))).scalars().all()
    for a in agents:
        dev = await db.get(Device, a.device_id)
        if dev is not None and dev.status == "online" and dev.discovery_tracked and (dev.last_seen is None or dev.last_seen < cutoff):
            dev.status, dev.status_changed_at = "offline", datetime.now(timezone.utc)
            await emit_event(db, "agent_offline", f"Endpoint agent on {a.hostname} stopped reporting", "warning", device_id=dev.id,
                             details={"agent": a.uuid, "last_heartbeat": a.last_heartbeat.isoformat() if a.last_heartbeat else None})
            n += 1
    return n


async def is_partitioned(db: AsyncSession, table: str) -> bool:
    return bool((await db.execute(text("SELECT 1 FROM pg_partitioned_table p JOIN pg_class c ON c.oid = p.partrelid WHERE c.relname = :t"),
                                  {"t": table})).scalar())


async def ensure_partitions(db: AsyncSession, days_ahead: int = 3) -> list[str]:
    created: list[str] = []
    today = datetime.now(timezone.utc).date()
    for table in PARTITIONED:
        if not await is_partitioned(db, table):
            continue
        for d in range(-1, days_ahead + 1):
            day = today + timedelta(days=d)
            name = f"{table}_p{day:%Y%m%d}"
            exists = (await db.execute(text("SELECT to_regclass(:n)"), {"n": name})).scalar()
            if exists:
                continue
            # A default partition may already hold rows for this day (written before maintenance ran): move them.
            nxt = day + timedelta(days=1)
            await db.execute(text(f"CREATE TABLE {name} (LIKE {table} INCLUDING DEFAULTS INCLUDING CONSTRAINTS)"))
            await db.execute(text(f"""WITH moved AS (DELETE FROM {table}_default WHERE ts >= '{day} 00:00:00+00' AND ts < '{nxt} 00:00:00+00' RETURNING *)
                                     INSERT INTO {name} SELECT * FROM moved"""))
            await db.execute(text(f"ALTER TABLE {table} ATTACH PARTITION {name} FOR VALUES FROM ('{day} 00:00:00+00') TO ('{nxt} 00:00:00+00')"))
            created.append(name)
    return created


async def cleanup(db: AsyncSession) -> dict:
    r = await get_section(db, "retention")
    now = datetime.now(timezone.utc)
    raw_cut = now - timedelta(days=int(r["endpoint_raw_days"]))
    out: dict = {}
    for table in PARTITIONED:
        if await is_partitioned(db, table):
            parts = (await db.execute(text("""SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
                                              JOIN pg_class p ON p.oid = i.inhparent WHERE p.relname = :t"""), {"t": table})).scalars().all()
            dropped = 0
            for name in parts:
                m = re.fullmatch(rf"{table}_p(\d{{8}})", name)
                if m and datetime.strptime(m.group(1), "%Y%m%d").replace(tzinfo=timezone.utc) + timedelta(days=1) <= raw_cut:
                    await db.execute(text(f"DROP TABLE {name}"))
                    dropped += 1
            await db.execute(text(f"DELETE FROM {table}_default WHERE ts < :c"), {"c": raw_cut})
            out[table] = f"{dropped} partitions dropped"
        else:
            res = await db.execute(text(f"DELETE FROM {table} WHERE ts < :c"), {"c": raw_cut})
            out[table] = res.rowcount
    for gran, key in (("1m", "endpoint_1m_days"), ("5m", "endpoint_5m_days"), ("1h", "endpoint_1h_days"), ("1d", "endpoint_1d_days")):
        cut = now - timedelta(days=int(r[key]))
        for t in ("endpoint_usage_rollups", "endpoint_app_rollups"):
            res = await db.execute(text(f"DELETE FROM {t} WHERE granularity = :g AND bucket < :c"), {"g": gran, "c": cut})
            out[f"{t}:{gran}"] = res.rowcount
    res = await db.execute(text("DELETE FROM endpoint_agent_events WHERE ts < :c"), {"c": now - timedelta(days=int(r["endpoint_events_days"]))})
    out["endpoint_agent_events"] = res.rowcount
    res = await db.execute(text("DELETE FROM endpoint_ingest_batches WHERE received_at < :c"), {"c": raw_cut - timedelta(days=1)})
    out["endpoint_ingest_batches"] = res.rowcount
    await db.execute(text("DELETE FROM endpoint_enrollment_tokens WHERE expires_at < :c"), {"c": now - timedelta(days=30)})
    return out
