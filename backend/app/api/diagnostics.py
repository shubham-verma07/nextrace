from __future__ import annotations

import asyncio
import time

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import get_session
from ..models import DiagnosticRun, IPAddress, IPConflict, IPHistory, SNMPCredential, User
from ..security import ROLES, audit, current_user, limiter, require_operator, require_viewer
from ..services import arpscan, diagnostics, netinfo, oui, snmp, subnetcalc
from ..services.alerting import emit_event
from ..services.settings_store import get_section
from ..services.validation import TargetError, parse_ip, validate_port, validate_target
from .common import to_dict

router = APIRouter(prefix="/api/diagnostics", tags=["diagnostics"])


async def _policy(db: AsyncSession, user: User) -> dict:
    cfg = await get_section(db, "diagnostics")
    limiter.check(f"diag:{user.id}", int(cfg["rate_limit_per_minute"]), 60)
    return cfg


async def _record(db: AsyncSession, user: User, tool: str, target: str | None, params: dict, status: str, duration_ms: float, summary: dict) -> None:
    db.add(DiagnosticRun(username=user.username, tool=tool, target=target, params=params, status=status,
                         duration_ms=duration_ms, summary=summary))
    await emit_event(db, "diagnostic_completed", f"{tool} {target or ''} by {user.username}: {status}", "info",
                     details={"tool": tool, "target": target, "status": status})
    await db.commit()


class PingIn(BaseModel):
    target: str = Field(max_length=253)
    count: int = Field(4, ge=1, le=100)
    timeout_s: float = Field(2.0, ge=0.2, le=10)
    interval_s: float = Field(1.0, ge=0.2, le=5)
    size: int | None = Field(None, ge=0, le=9000)
    family: str | None = Field(None, pattern="^(4|6)$")


@router.post("/ping")
async def ping(body: PingIn, user: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    cfg = await _policy(db, user)
    if body.count > cfg["max_ping_count"]:
        raise HTTPException(400, f"Packet count is limited to {cfg['max_ping_count']}")
    target, ip = await validate_target(body.target, cfg["allow_public"], body.family)
    started = time.perf_counter()
    res = await diagnostics.ping(ip, body.count, body.timeout_s, body.interval_s, body.size,
                                 body.family or str(parse_ip(ip).version))
    res.update(target=target, resolved_ip=ip)
    await _record(db, user, "ping", target, body.model_dump(), "reachable" if res["reachable"] else "unreachable",
                  (time.perf_counter() - started) * 1000, {k: res[k] for k in ("sent", "received", "loss_pct", "avg_ms")})
    return res


class TraceIn(BaseModel):
    target: str = Field(max_length=253)
    max_hops: int = Field(30, ge=1, le=64)
    probes: int = Field(3, ge=1, le=5)
    timeout_s: float = Field(2.0, ge=0.5, le=10)
    family: str | None = Field(None, pattern="^(4|6)$")
    resolve_names: bool = True


@router.post("/traceroute")
async def traceroute(body: TraceIn, user: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    cfg = await _policy(db, user)
    if body.max_hops > cfg["max_traceroute_hops"]:
        raise HTTPException(400, f"Max hops is limited to {cfg['max_traceroute_hops']}")
    target, ip = await validate_target(body.target, cfg["allow_public"], body.family)
    started = time.perf_counter()
    res = await diagnostics.traceroute(target, ip, body.max_hops, body.probes, body.timeout_s,
                                       body.family or str(parse_ip(ip).version), body.resolve_names)
    await _record(db, user, "traceroute", target, body.model_dump(), "reached" if res.get("reached") else "not reached",
                  (time.perf_counter() - started) * 1000, {"hops": res.get("hop_count"), "reached": res.get("reached")})
    return res


class DnsIn(BaseModel):
    name: str = Field(max_length=253)
    type: str = Field("A", pattern="^(A|AAAA|CNAME|MX|NS|TXT|SOA|PTR|SRV|CAA)$")
    server: str | None = None
    timeout_s: float = Field(3.0, ge=0.5, le=10)


@router.post("/dns")
async def dns_lookup(body: DnsIn, user: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    cfg = await _policy(db, user)
    name = body.name.strip()
    if not name or name.startswith("-"):
        raise HTTPException(400, "Invalid query name")
    rtype = body.type
    try:  # an IP with type A/AAAA means a reverse lookup
        parse_ip(name)
        rtype = "PTR"
    except TargetError:
        pass
    server = None
    if body.server:
        server = str(parse_ip(body.server))
        _, _ip = await validate_target(server, cfg["allow_public"])
    res = await diagnostics.dns_lookup(name, rtype, server, body.timeout_s)
    await _record(db, user, "dns", name, body.model_dump(), res["status"], res["response_ms"], {"type": rtype, "records": len(res["records"])})
    return res


class TcpIn(BaseModel):
    host: str = Field(max_length=253)
    port: int
    timeout_s: float = Field(3.0, ge=0.2, le=15)


@router.post("/tcp")
async def tcp_check(body: TcpIn, user: User = Depends(current_user), db: AsyncSession = Depends(get_session)):
    cfg = await _policy(db, user)
    if ROLES.get(user.role, 0) < ROLES.get(cfg["tcp_check_role"], 1):
        raise HTTPException(403, f"TCP port checks require the {cfg['tcp_check_role']} role")
    validate_port(body.port)
    host, ip = await validate_target(body.host, cfg["allow_public"])
    res = await diagnostics.tcp_check(host, ip, body.port, body.timeout_s)
    await _record(db, user, "tcp", f"{host}:{body.port}", body.model_dump(), res["status"], res["response_ms"] or 0, {"open": res["open"]})
    return res


@router.get("/subnet")
async def subnet_calc(cidr: str = Query(..., max_length=64), _: User = Depends(require_viewer)):
    return subnetcalc.calculate(cidr)


class SnmpProbeIn(BaseModel):
    host: str = Field(max_length=253)
    credential_id: int | None = None
    version: str | None = Field(None, pattern="^(2c|3)$")
    community: str | None = Field(None, max_length=128)
    username: str | None = Field(None, max_length=64)
    auth_protocol: str | None = Field(None, pattern="^(MD5|SHA|SHA224|SHA256|SHA384|SHA512)$")
    auth_key: str | None = Field(None, max_length=128)
    priv_protocol: str | None = Field(None, pattern="^(DES|AES|AES128|AES192|AES256)$")
    priv_key: str | None = Field(None, max_length=128)
    port: int = Field(161, ge=1, le=65535)
    timeout_s: float = Field(2.0, ge=0.5, le=10)
    include_interfaces: bool = True


@router.post("/snmp")
async def snmp_probe(body: SnmpProbeIn, request: Request, user: User = Depends(require_operator), db: AsyncSession = Depends(get_session)):
    await _policy(db, user)
    # SNMP probing is restricted to private/local targets regardless of the diagnostics policy
    host, ip = await validate_target(body.host, allow_public=False)
    if body.credential_id:
        c = await db.get(SNMPCredential, body.credential_id)
        if not c:
            raise HTTPException(404, "Credential not found")
        auth = snmp.SNMPAuth.from_credential(c)
    else:
        if body.version not in ("2c", "3"):
            raise HTTPException(400, "Choose a stored credential or provide version and credentials")
        auth = snmp.SNMPAuth(version=body.version, community=body.community, username=body.username,
                             auth_protocol=body.auth_protocol, auth_key=body.auth_key, priv_protocol=body.priv_protocol,
                             priv_key=body.priv_key, port=body.port, timeout_s=body.timeout_s, retries=1)
    started = time.perf_counter()
    icmp = await diagnostics.ping(ip, count=1, timeout_s=1.0, interval_s=0.2)
    timing: dict = {"icmp_reachable": icmp["reachable"], "icmp_ms": icmp["avg_ms"], "snmp_version": auth.version}
    t0 = time.perf_counter()
    try:
        await asyncio.wait_for(snmp.get(ip, auth, [snmp.SYS["descr"]]), auth.timeout_s * (auth.retries + 1) + 2)
        timing.update(snmp_reachable=True, response_ms=round((time.perf_counter() - t0) * 1000, 2))
    except Exception as e:  # noqa: BLE001
        timing.update(snmp_reachable=False, response_ms=None, query_error=str(e)[:200] or "timeout")
    try:
        if not timing["snmp_reachable"]:
            raise snmp.SNMPError(timing.get("query_error") or "No SNMP response")
        res = await asyncio.wait_for(snmp.probe(ip, auth, body.include_interfaces), 60)
        status = "ok"
    except (snmp.SNMPError, asyncio.TimeoutError) as e:
        res, status = {"error": str(e) or "SNMP request timed out"}, "failed"
    except Exception as e:  # noqa: BLE001
        res, status = {"error": f"SNMP error: {e}"[:300]}, "failed"
    params = {"host": host, "version": auth.version, "credential_id": body.credential_id, "port": auth.port}  # no secrets
    await audit(db, "snmp_probe", user, ip, params, request)
    await _record(db, user, "snmp", host, params, status, (time.perf_counter() - started) * 1000, {"interfaces": len(res.get("interfaces", []))})
    for i in res.get("interfaces", []):
        i.get("counters", {}).pop("bits", None)
    return {"host": host, "resolved_ip": ip, "version": auth.version, "diagnostic": timing, **res}


class ConflictIn(BaseModel):
    ip: str


@router.post("/ip-conflict")
async def ip_conflict(body: ConflictIn, request: Request, user: User = Depends(require_operator), db: AsyncSession = Depends(get_session)):
    await _policy(db, user)
    ip = str(parse_ip(body.ip))
    ifaces = await netinfo.list_interfaces()
    local = arpscan.interface_for(f"{ip}/32", ifaces)
    result: dict = {"ip": ip, "method": None, "replies": [], "conflict": None, "notes": []}
    started = time.perf_counter()
    if local and arpscan.can_arp_scan():
        iface, src_ip, src_mac = local
        replies = await asyncio.to_thread(arpscan.arp_scan, iface, src_mac, src_ip, [ip], 10, 3.0, 3)
        macs = replies.get(ip).macs if ip in replies else []
        result["method"] = f"active ARP probe on {iface} (3 rounds, 3 s listen)"
        result["replies"] = [{"mac": m, "vendor": oui.lookup(m)} for m in macs]
        result["conflict"] = len(macs) > 1
        if not macs:
            result["notes"].append("No ARP reply: the address appears unused on this segment.")
    else:
        result["method"] = "kernel neighbor table (no raw-socket ARP available or target not on a local segment)"
        neigh = [n for n in await netinfo.neighbors() if n["ip"] == ip and n.get("mac")]
        result["replies"] = [{"mac": n["mac"], "vendor": oui.lookup(n["mac"]), "state": n["state"]} for n in neigh]
        result["conflict"] = None
        result["notes"].append("The kernel cache holds one MAC per IP, so duplicates cannot be proven with this method.")
    rec = (await db.execute(select(IPAddress).where(IPAddress.ip == ip))).scalar_one_or_none()
    result["inventory_mac"] = rec.mac if rec else None
    hist = (await db.execute(select(IPHistory).where(IPHistory.ip == ip, IPHistory.change == "mac_change").order_by(IPHistory.ts.desc()).limit(20))).scalars()
    result["mac_history"] = [to_dict(h) for h in hist]
    result["recorded_conflicts"] = [to_dict(c) for c in (await db.execute(select(IPConflict).where(IPConflict.ip == ip))).scalars()]
    if result["conflict"]:
        from ..services.discovery import record_conflict

        await record_conflict(db, ip, [r["mac"] for r in result["replies"]], "confirmed", {"method": "IP conflict diagnostic", "by": user.username})
    await _record(db, user, "ip_conflict", ip, {"ip": ip}, "conflict" if result["conflict"] else "no conflict detected",
                  (time.perf_counter() - started) * 1000, {"macs": [r["mac"] for r in result["replies"]]})
    return result


@router.get("/history")
async def history(tool: str | None = None, limit: int = Query(100, le=1000), _: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    q = select(DiagnosticRun)
    if tool:
        q = q.where(DiagnosticRun.tool == tool)
    return [to_dict(r) for r in (await db.execute(q.order_by(DiagnosticRun.ts.desc()).limit(limit))).scalars()]


# =========================================================================== advanced diagnostics
import ipaddress as _ipaddress  # noqa: E402
import json as _json  # noqa: E402

from fastapi.responses import StreamingResponse  # noqa: E402

from ..db import sessionmaker  # noqa: E402
from ..models import Subnet  # noqa: E402


def _ndjson(gen, user: User, tool: str, target: str, params: dict):
    """Stream results as newline-delimited JSON and record the run when the stream ends."""
    async def body():
        started = time.perf_counter()
        last: dict = {}
        status = "completed"
        try:
            async for item in gen:
                last = item
                yield _json.dumps(item, default=str) + "\n"
        except FileNotFoundError as e:
            status = "failed"
            yield _json.dumps({"type": "error", "message": str(e)}) + "\n"
        finally:
            summary = {k: last.get(k) for k in ("sent", "received", "loss_pct", "avg_ms", "cycle") if k in last}
            if last.get("hops"):
                summary["hops"] = len(last["hops"])
            async with sessionmaker()() as db:
                await _record(db, user, tool, target, params, status, (time.perf_counter() - started) * 1000, summary)

    return StreamingResponse(body(), media_type="application/x-ndjson",
                             headers={"X-Accel-Buffering": "no", "Cache-Control": "no-store"})


class LivePingIn(BaseModel):
    target: str = Field(max_length=253)
    count: int = Field(60, ge=1, le=3600)
    interval_s: float = Field(1.0, ge=0.2, le=60)
    timeout_s: float = Field(2.0, ge=0.2, le=10)
    size: int | None = Field(None, ge=0, le=9000)
    family: str | None = Field(None, pattern="^(4|6)$")


@router.post("/ping/stream")
async def ping_stream(body: LivePingIn, user: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    """Continuous ping: one JSON line per reply or timeout, then a summary line."""
    cfg = await _policy(db, user)
    if body.count > cfg["max_live_ping_count"]:
        raise HTTPException(400, f"Live ping is limited to {cfg['max_live_ping_count']} packets (Settings > Diagnostics)")
    target, ip = await validate_target(body.target, cfg["allow_public"], body.family)
    fam = body.family or str(parse_ip(ip).version)
    gen = diagnostics.ping_stream(ip, body.count, body.interval_s, body.timeout_s, body.size, fam)
    return _ndjson(gen, user, "ping_live", target, body.model_dump())


class MtrIn(BaseModel):
    target: str = Field(max_length=253)
    cycles: int = Field(10, ge=1, le=1000)
    interval_s: float = Field(1.0, ge=0.5, le=30)
    max_hops: int = Field(30, ge=1, le=64)
    family: str | None = Field(None, pattern="^(4|6)$")


@router.post("/mtr")
async def mtr(body: MtrIn, user: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    cfg = await _policy(db, user)
    if body.cycles > cfg["max_mtr_cycles"]:
        raise HTTPException(400, f"MTR is limited to {cfg['max_mtr_cycles']} cycles (Settings > Diagnostics)")
    if body.max_hops > cfg["max_traceroute_hops"]:
        raise HTTPException(400, f"Max hops is limited to {cfg['max_traceroute_hops']}")
    target, ip = await validate_target(body.target, cfg["allow_public"], body.family)
    fam = body.family or str(parse_ip(ip).version)
    gen = diagnostics.mtr_stream(ip, body.cycles, body.interval_s, fam, body.max_hops)
    return _ndjson(gen, user, "mtr", target, body.model_dump())


class MtuIn(BaseModel):
    target: str = Field(max_length=253)
    max_mtu: int = Field(1500, ge=576, le=9216)
    family: str | None = Field(None, pattern="^(4|6)$")
    timeout_s: float = Field(1.0, ge=0.2, le=5)


@router.post("/mtu")
async def mtu(body: MtuIn, user: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    cfg = await _policy(db, user)
    target, ip = await validate_target(body.target, cfg["allow_public"], body.family)
    fam = body.family or str(parse_ip(ip).version)
    if fam == "6" and body.max_mtu < 1280:
        raise HTTPException(400, "IPv6 requires an MTU of at least 1280")
    started = time.perf_counter()
    res = await diagnostics.mtu_test(ip, fam, body.max_mtu, body.timeout_s)
    res["target_name"] = target
    await _record(db, user, "mtu", target, body.model_dump(), "measured" if res["path_mtu"] else "failed",
                  (time.perf_counter() - started) * 1000, {"path_mtu": res["path_mtu"]})
    return res


class HttpIn(BaseModel):
    url: str = Field(max_length=2000)
    method: str = Field("GET", pattern="^(GET|HEAD)$")
    timeout_s: float = Field(10, ge=1, le=30)
    verify_tls: bool = True
    max_redirects: int = Field(10, ge=0, le=20)


@router.post("/http")
async def http_check(body: HttpIn, user: User = Depends(current_user), db: AsyncSession = Depends(get_session)):
    cfg = await _policy(db, user)
    if ROLES.get(user.role, 0) < ROLES.get(cfg["tcp_check_role"], 1):
        raise HTTPException(403, f"HTTP checks require the {cfg['tcp_check_role']} role")
    from urllib.parse import urlsplit

    parts = urlsplit(body.url.strip())
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password:
        raise HTTPException(400, "Enter an http:// or https:// URL without credentials")
    if parts.port is not None:
        validate_port(parts.port)

    async def check_host(h: str) -> str:
        _, ip = await validate_target(h, cfg["allow_public"])
        return ip

    await check_host(parts.hostname)
    started = time.perf_counter()
    try:
        res = await diagnostics.http_diagnose(body.url.strip(), check_host, body.timeout_s, body.verify_tls, body.method, body.max_redirects)
    except TargetError as e:
        raise HTTPException(400, f"Redirect target rejected: {e}")
    await _record(db, user, "http", body.url[:255], body.model_dump(), str(res.get("status") or "failed"),
                  (time.perf_counter() - started) * 1000, {"status": res.get("status"), "redirects": res.get("redirect_count"),
                                                           "ms": res.get("total_ms")})
    return res


class TlsIn(BaseModel):
    host: str = Field(max_length=253)
    port: int = Field(443, ge=1, le=65535)
    server_name: str | None = Field(None, max_length=253)
    timeout_s: float = Field(5, ge=1, le=20)


@router.post("/tls")
async def tls_check(body: TlsIn, user: User = Depends(current_user), db: AsyncSession = Depends(get_session)):
    cfg = await _policy(db, user)
    if ROLES.get(user.role, 0) < ROLES.get(cfg["tcp_check_role"], 1):
        raise HTTPException(403, f"TLS checks require the {cfg['tcp_check_role']} role")
    host, ip = await validate_target(body.host, cfg["allow_public"])
    sni = body.server_name.strip() if body.server_name else None
    if sni:
        from ..services.validation import is_hostname

        if not is_hostname(sni) or sni.startswith("-"):
            raise HTTPException(400, "Invalid server name")
    res = await diagnostics.tls_check(host, ip, body.port, sni, body.timeout_s)
    await _record(db, user, "tls", f"{host}:{body.port}", body.model_dump(), res["status"], res["duration_ms"],
                  {"days_left": (res.get("certificate") or {}).get("days_left"), "verified": res.get("verified")})
    return res


class SshIn(BaseModel):
    host: str = Field(max_length=253)
    port: int = Field(22, ge=1, le=65535)
    timeout_s: float = Field(5, ge=0.5, le=20)


@router.post("/ssh")
async def ssh_check(body: SshIn, user: User = Depends(current_user), db: AsyncSession = Depends(get_session)):
    cfg = await _policy(db, user)
    if ROLES.get(user.role, 0) < ROLES.get(cfg["tcp_check_role"], 1):
        raise HTTPException(403, f"SSH checks require the {cfg['tcp_check_role']} role")
    host, ip = await validate_target(body.host, cfg["allow_public"])
    started = time.perf_counter()
    res = await diagnostics.ssh_check(host, ip, body.port, body.timeout_s)
    await _record(db, user, "ssh", f"{host}:{body.port}", body.model_dump(), res["status"], (time.perf_counter() - started) * 1000,
                  {"software": res.get("software")})
    return res


class WolIn(BaseModel):
    mac: str
    broadcast: str = "255.255.255.255"
    port: int = Field(9, ge=1, le=65535)


@router.post("/wol")
async def wake_on_lan(body: WolIn, request: Request, user: User = Depends(current_user), db: AsyncSession = Depends(get_session)):
    cfg = await _policy(db, user)
    if ROLES.get(user.role, 0) < ROLES.get(cfg.get("wol_role", "operator"), 1):
        raise HTTPException(403, f"Wake-on-LAN requires the {cfg.get('wol_role', 'operator')} role")
    from ..services.validation import normalize_mac

    mac = normalize_mac(body.mac)
    if not mac or mac in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00") or int(mac[:2], 16) & 1:
        raise HTTPException(400, "Enter a valid unicast MAC address")
    if body.port not in (7, 9):
        raise HTTPException(400, "Wake-on-LAN uses UDP port 7 or 9")
    try:
        b = _ipaddress.IPv4Address(body.broadcast)
    except ValueError:
        raise HTTPException(400, "Broadcast address must be an IPv4 address")
    allowed = {"255.255.255.255"}
    for c in (await db.execute(select(Subnet.cidr))).scalars():
        n = _ipaddress.ip_network(c)
        if n.version == 4:
            allowed.add(str(n.broadcast_address))
    for s in await netinfo.local_subnets():
        allowed.add(str(_ipaddress.ip_network(s["cidr"]).broadcast_address))
    if str(b) not in allowed:
        raise HTTPException(400, f"Broadcast must be 255.255.255.255 or the broadcast address of a local or IPAM subnet "
                                 f"({', '.join(sorted(allowed)[:6])})")
    res = await diagnostics.send_wol(mac, str(b), body.port)
    await audit(db, "wake_on_lan", user, mac, {"broadcast": str(b), "port": body.port}, request)
    await _record(db, user, "wol", mac, body.model_dump(), "sent", 0, {"broadcast": str(b)})
    return res


class DnsCompareIn(BaseModel):
    name: str = Field(max_length=253)
    type: str = Field("A", pattern="^(A|AAAA|CNAME|MX|NS|TXT|SOA|PTR)$")
    servers: list[str] = Field(min_length=1, max_length=8)
    timeout_s: float = Field(3.0, ge=0.5, le=10)


@router.post("/dns/compare")
async def dns_compare(body: DnsCompareIn, user: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    cfg = await _policy(db, user)
    name = body.name.strip()
    if not name or name.startswith("-"):
        raise HTTPException(400, "Invalid query name")
    servers = []
    for s in body.servers:
        ip = str(parse_ip(s.strip()))
        await validate_target(ip, cfg["allow_public"])
        servers.append(ip)
    started = time.perf_counter()
    res = await diagnostics.dns_compare(name, body.type, list(dict.fromkeys(servers)), body.timeout_s)
    await _record(db, user, "dns_compare", name, body.model_dump(), "consistent" if res["consistent"] else "inconsistent",
                  (time.perf_counter() - started) * 1000, {"servers": len(servers), "fastest": res["fastest"]})
    return res


class DnsMultiIn(BaseModel):
    name: str = Field(max_length=253)
    types: list[str] = Field(default_factory=lambda: ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA"], max_length=8)
    server: str | None = None
    timeout_s: float = Field(3.0, ge=0.5, le=10)


@router.post("/dns/multi")
async def dns_multi(body: DnsMultiIn, user: User = Depends(require_viewer), db: AsyncSession = Depends(get_session)):
    """Query several record types at once (forward), or PTR when the name is an IP (reverse)."""
    cfg = await _policy(db, user)
    name = body.name.strip()
    if not name or name.startswith("-"):
        raise HTTPException(400, "Invalid query name")
    allowed = {"A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "PTR"}
    types = [t for t in dict.fromkeys(t.upper() for t in body.types) if t in allowed]
    try:
        parse_ip(name)
        types = ["PTR"]
    except TargetError:
        pass
    server = None
    if body.server:
        server = str(parse_ip(body.server))
        await validate_target(server, cfg["allow_public"])
    started = time.perf_counter()
    results = await asyncio.gather(*(diagnostics.dns_lookup(name, t, server, body.timeout_s) for t in types))
    await _record(db, user, "dns_multi", name, body.model_dump(), "completed", (time.perf_counter() - started) * 1000,
                  {"types": types, "records": sum(len(r["records"]) for r in results)})
    return {"name": name, "server": server, "results": results}
