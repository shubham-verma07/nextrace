"""Network diagnostics engine: ping, traceroute/tracepath, DNS, TCP and HTTP checks.

Every function takes already-validated arguments (see validation.py) and runs
external tools through proc.run_cmd (argv only, no shell).
"""
from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
import ssl
import statistics
import time

import dns.asyncresolver
import dns.exception
import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype
import dns.resolver
import dns.reversename
import httpx

from .proc import run_cmd, which

PING_LINE = re.compile(r"icmp_seq=(\d+).*?time[=<]([\d.]+)\s*ms")
PING_SUMMARY = re.compile(r"(\d+) packets transmitted, (\d+) (?:packets )?received(?:, \+(\d+) errors)?")
PING_RTT = re.compile(r"= ([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+) ms")
PING_ERR = re.compile(r"From (\S+).*?icmp_seq=(\d+) (.+)$")
PING_TTL = re.compile(r"\bttl=(\d+)")


def parse_ping(output: str, count: int) -> dict:
    rtts: list[float] = []
    errors: list[str] = []
    ttl = None
    for line in output.splitlines():
        m = PING_LINE.search(line)
        if m:
            rtts.append(float(m.group(2)))
            t = PING_TTL.search(line)
            if t and ttl is None:
                ttl = int(t.group(1))
            continue
        e = PING_ERR.search(line)
        if e:
            errors.append(f"{e.group(1)}: {e.group(3).strip()}")
    sent, received = count, len(rtts)
    s = PING_SUMMARY.search(output)
    if s:
        sent, received = int(s.group(1)), int(s.group(2))
    loss = round(100.0 * (sent - received) / sent, 1) if sent else 100.0
    jitter = None
    if len(rtts) >= 2:
        jitter = round(statistics.mean(abs(rtts[i] - rtts[i - 1]) for i in range(1, len(rtts))), 3)
    return {
        "sent": sent,
        "received": received,
        "lost": sent - received,
        "loss_pct": loss,
        "min_ms": round(min(rtts), 3) if rtts else None,
        "avg_ms": round(statistics.mean(rtts), 3) if rtts else None,
        "max_ms": round(max(rtts), 3) if rtts else None,
        "mdev_ms": round(statistics.pstdev(rtts), 3) if len(rtts) >= 2 else None,
        "jitter_ms": jitter,
        "rtts": rtts,
        "ttl": ttl,
        "errors": list(dict.fromkeys(errors))[:10],
    }


async def ping(
    target: str,
    count: int = 4,
    timeout_s: float = 2.0,
    interval_s: float = 1.0,
    size: int | None = None,
    family: str | None = None,
) -> dict:
    argv = ["ping", "-n", "-c", str(count), "-W", f"{timeout_s:g}", "-i", f"{interval_s:g}"]
    if size is not None:
        argv += ["-s", str(size)]
    if family in {"4", "6"}:
        argv.append(f"-{family}")
    argv.append(target)
    started = time.perf_counter()
    r = await run_cmd(argv, timeout=count * (interval_s + timeout_s) + 10)
    res = parse_ping(r.stdout, count)
    res["duration_ms"] = round((time.perf_counter() - started) * 1000, 1)
    res["raw"] = r.stdout[-4000:]
    if r.returncode == 127:
        res["error"] = "ping is not installed"
    elif r.returncode not in (0, 1) and not res["received"]:
        res["error"] = (r.stderr.strip() or r.stdout.strip().splitlines()[-1:] or ["ping failed"])[0][:300]
    res["reachable"] = res["received"] > 0
    return res


# --------------------------------------------------------------------------- traceroute
TR_HOP = re.compile(r"^\s*(\d+)\s+(.*)$")
TR_TOKEN = re.compile(r"(\*)|(!\S*)|([\d.]+)\s*ms|([0-9a-fA-F:.]+[0-9a-fA-F])")


def parse_traceroute(output: str) -> list[dict]:
    hops = []
    for line in output.splitlines()[1:]:
        m = TR_HOP.match(line)
        if not m:
            continue
        hop_no = int(m.group(1))
        probes: list[dict] = []
        current_ip = None
        flags: list[str] = []
        for t in TR_TOKEN.finditer(m.group(2)):
            star, flag, ms, ip = t.groups()
            if star:
                probes.append({"ip": None, "rtt_ms": None})
            elif flag:
                flags.append(flag)
            elif ms is not None:
                probes.append({"ip": current_ip, "rtt_ms": float(ms)})
            elif ip:
                try:
                    ipaddress.ip_address(ip)
                    current_ip = ip
                except ValueError:
                    pass
        hops.append(_hop_summary(hop_no, probes, flags))
    return hops


def _hop_summary(hop_no: int, probes: list[dict], flags: list[str]) -> dict:
    rtts = [p["rtt_ms"] for p in probes if p["rtt_ms"] is not None]
    ips = list(dict.fromkeys(p["ip"] for p in probes if p["ip"]))
    sent = len(probes) or 1
    status = "ok" if rtts else "timeout"
    if flags:
        status = "unreachable" if any(f in {"!H", "!N", "!P", "!X", "!S", "!F"} or f.startswith("!") for f in flags) else status
    return {
        "hop": hop_no,
        "ips": ips,
        "ip": ips[0] if ips else None,
        "hostnames": {},
        "rtts": rtts,
        "min_ms": min(rtts) if rtts else None,
        "avg_ms": round(sum(rtts) / len(rtts), 3) if rtts else None,
        "max_ms": max(rtts) if rtts else None,
        "loss_pct": round(100 * (sent - len(rtts)) / sent, 1),
        "status": status,
        "flags": flags,
        "multiple_responders": len(ips) > 1,
    }


TP_LINE = re.compile(r"^\s*(\d+)\??:\s+(\S+)\s+(?:([\d.]+)ms)?(.*)$")


def parse_tracepath(output: str) -> list[dict]:
    hops: dict[int, dict] = {}
    for line in output.splitlines():
        m = TP_LINE.match(line)
        if not m or m.group(2) == "[LOCALHOST]":
            continue
        n = int(m.group(1))
        ip = m.group(2) if m.group(2) != "no" else None
        rtt = float(m.group(3)) if m.group(3) else None
        h = hops.setdefault(n, {"probes": [], "flags": []})
        if ip and "reply" in m.group(4) and not rtt:
            ip = None
        h["probes"].append({"ip": ip, "rtt_ms": rtt})
        if "reached" in m.group(4):
            h["flags"].append("reached")
    return [_hop_summary(n, h["probes"], [f for f in h["flags"] if f != "reached"]) for n, h in sorted(hops.items())]


async def reverse_lookup(ip: str, timeout: float = 2.0) -> str | None:
    loop = asyncio.get_running_loop()
    try:
        host, _ = await asyncio.wait_for(loop.getnameinfo((ip, 0), socket.NI_NAMEREQD), timeout)
        return host
    except (socket.gaierror, socket.herror, asyncio.TimeoutError, OSError):
        return None


async def traceroute(
    target: str,
    resolved_ip: str,
    max_hops: int = 30,
    probes: int = 3,
    timeout_s: float = 2.0,
    family: str | None = None,
    resolve_names: bool = True,
) -> dict:
    started = time.perf_counter()
    tool = "traceroute" if which("traceroute") else ("tracepath" if which("tracepath") else None)
    if tool is None:
        return {"error": "Neither traceroute nor tracepath is installed", "hops": []}
    if tool == "traceroute":
        argv = ["traceroute", "-n", "-q", str(probes), "-w", f"{timeout_s:g}", "-m", str(max_hops)]
        if family in {"4", "6"}:
            argv.append(f"-{family}")
        argv.append(resolved_ip)
        r = await run_cmd(argv, timeout=max_hops * probes * timeout_s + 15)
        hops = parse_traceroute(r.stdout)
    else:
        argv = ["tracepath", "-n", "-m", str(max_hops)]
        if family in {"4", "6"}:
            argv.append(f"-{family}")
        argv.append(resolved_ip)
        r = await run_cmd(argv, timeout=max_hops * 3 + 15)
        hops = parse_tracepath(r.stdout)
    if resolve_names:
        ips = {ip for h in hops for ip in h["ips"]}
        names = await asyncio.gather(*(reverse_lookup(ip) for ip in ips))
        lookup = dict(zip(ips, names))
        for h in hops:
            h["hostnames"] = {ip: lookup.get(ip) for ip in h["ips"]}
            h["hostname"] = lookup.get(h["ip"]) if h["ip"] else None
    reached = any(resolved_ip in h["ips"] for h in hops)
    # Collapse the trailing run of all-timeout hops that traceroute prints until max_hops
    trailing = 0
    for h in reversed(hops):
        if h["status"] == "timeout":
            trailing += 1
        else:
            break
    return {
        "tool": tool,
        "target": target,
        "resolved_ip": resolved_ip,
        "reached": reached,
        "hop_count": len(hops),
        "trailing_timeouts": trailing,
        "hops": hops,
        "note": None if reached else (
            "Destination did not respond within the hop limit. Timeout hops usually mean ICMP is "
            "filtered or rate-limited by that router; they are not by themselves evidence of an outage."
        ),
        "duration_ms": round((time.perf_counter() - started) * 1000, 1),
        "raw": r.stdout[-8000:],
        "error": (r.stderr.strip()[:300] or None) if r.returncode not in (0,) and not hops else None,
    }


# --------------------------------------------------------------------------- DNS
DNS_TYPES = {"A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "PTR", "SRV", "CAA"}


async def dns_lookup(name: str, rtype: str, server: str | None = None, timeout_s: float = 3.0) -> dict:
    rtype = rtype.upper()
    resolver = dns.asyncresolver.Resolver()
    if server:
        resolver.nameservers = [server]
    resolver.lifetime = timeout_s
    resolver.timeout = timeout_s
    qname = name
    if rtype == "PTR":
        try:
            qname = dns.reversename.from_address(name).to_text()
        except (dns.exception.SyntaxError, ValueError):
            qname = name
    started = time.perf_counter()
    out = {
        "query": name,
        "qname": qname,
        "type": rtype,
        "server": server or (resolver.nameservers[0] if resolver.nameservers else None),
        "records": [],
        "status": "NOERROR",
        "ttl": None,
        "authoritative": None,
    }
    try:
        ans = await resolver.resolve(qname, rtype, raise_on_no_answer=False)
        out["status"] = dns.rcode.to_text(ans.response.rcode())
        out["authoritative"] = bool(ans.response.flags & dns.flags.AA)
        out["server"] = getattr(ans, "nameserver", out["server"])
        if ans.rrset is not None:
            out["ttl"] = ans.rrset.ttl
            for rd in ans.rrset:
                out["records"].append({"type": rtype, "value": rd.to_text(), "ttl": ans.rrset.ttl})
        else:
            out["status"] = "NOANSWER"
        # CNAME chain
        for rr in ans.response.answer:
            if rr.rdtype == dns.rdatatype.CNAME and rtype != "CNAME":
                for rd in rr:
                    out["records"].insert(0, {"type": "CNAME", "value": rd.to_text(), "ttl": rr.ttl, "name": rr.name.to_text()})
    except dns.resolver.NXDOMAIN:
        out["status"] = "NXDOMAIN"
    except dns.resolver.NoNameservers as e:
        out["status"] = "SERVFAIL"
        out["error"] = str(e)[:300]
    except (dns.exception.Timeout, dns.resolver.LifetimeTimeout):
        out["status"] = "TIMEOUT"
    except dns.exception.DNSException as e:
        out["status"] = "ERROR"
        out["error"] = str(e)[:300]
    out["response_ms"] = round((time.perf_counter() - started) * 1000, 2)
    return out


# --------------------------------------------------------------------------- TCP / HTTP
async def tcp_check(host: str, resolved_ip: str, port: int, timeout_s: float = 3.0) -> dict:
    started = time.perf_counter()
    out = {"host": host, "resolved_ip": resolved_ip, "port": port, "open": False, "status": "unknown", "error": None}
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(resolved_ip, port), timeout_s)
        out["response_ms"] = round((time.perf_counter() - started) * 1000, 2)
        out["open"] = True
        out["status"] = "open"
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), 1)
        except (asyncio.TimeoutError, OSError):
            pass
    except asyncio.TimeoutError:
        out["status"] = "filtered/timeout"
        out["error"] = f"No response within {timeout_s:g}s (port filtered or host down)"
    except ConnectionRefusedError:
        out["status"] = "closed"
        out["error"] = "Connection refused (host reachable, port closed)"
        out["response_ms"] = round((time.perf_counter() - started) * 1000, 2)
    except OSError as e:
        out["status"] = "error"
        out["error"] = e.strerror or str(e)
    out.setdefault("response_ms", None)
    return out


async def http_check(url: str, timeout_s: float, verify_tls: bool = True, expect_status: int | None = None) -> dict:
    started = time.perf_counter()
    try:
        ctx: ssl.SSLContext | bool = verify_tls
        async with httpx.AsyncClient(verify=ctx, timeout=timeout_s, follow_redirects=False, trust_env=False) as c:
            r = await c.get(url, headers={"User-Agent": "NexTrace-Heartbeat/1.0"})
        ms = round((time.perf_counter() - started) * 1000, 2)
        ok = (r.status_code == expect_status) if expect_status else (200 <= r.status_code < 400)
        return {"ok": ok, "status_code": r.status_code, "latency_ms": ms, "error": None if ok else f"HTTP {r.status_code}"}
    except httpx.TimeoutException:
        return {"ok": False, "status_code": None, "latency_ms": None, "error": "timeout"}
    except httpx.HTTPError as e:
        return {"ok": False, "status_code": None, "latency_ms": None, "error": str(e)[:200] or e.__class__.__name__}


# --------------------------------------------------------------------------- live ping (streaming)
async def ping_stream(target: str, count: int, interval_s: float, timeout_s: float, size: int | None, family: str | None):
    """Yield one dict per reply/timeout while `ping` runs, then a summary."""
    from .proc import stream_cmd

    argv = ["ping", "-n", "-O", "-c", str(count), "-W", f"{timeout_s:g}", "-i", f"{interval_s:g}"]
    if size is not None:
        argv += ["-s", str(size)]
    if family in {"4", "6"}:
        argv.append(f"-{family}")
    argv.append(target)
    lines: list[str] = []
    async for line in stream_cmd(argv, timeout=count * (interval_s + timeout_s) + 15):
        lines.append(line)
        m = PING_LINE.search(line)
        if m:
            t = PING_TTL.search(line)
            yield {"type": "reply", "seq": int(m.group(1)), "rtt_ms": float(m.group(2)), "ttl": int(t.group(1)) if t else None}
            continue
        m = re.search(r"no answer yet for icmp_seq=(\d+)", line)
        if m:
            yield {"type": "timeout", "seq": int(m.group(1))}
            continue
        e = PING_ERR.search(line)
        if e:
            yield {"type": "error", "seq": int(e.group(2)), "message": f"{e.group(1)}: {e.group(3).strip()}"}
    summary = parse_ping("\n".join(lines), count)
    summary.pop("rtts", None)
    if not any(PING_LINE.search(l) or PING_SUMMARY.search(l) for l in lines) and lines:
        summary["error"] = lines[-1][:300]
    yield {"type": "summary", **summary}


# --------------------------------------------------------------------------- MTR
MTR_RAW = re.compile(r"^([xhpd]) (\d+) (\S+)(?: (\d+))?")


async def mtr_stream(target_ip: str, cycles: int, interval_s: float, family: str | None, max_hops: int = 30):
    """Continuous per-hop route analysis. Uses `mtr --raw` (TTL-limited probes) when installed;
    otherwise discovers the path with traceroute and pings every hop each cycle (ICMP echo)."""
    from .proc import stream_cmd

    stats: dict[int, dict] = {}

    def hop(n: int) -> dict:
        return stats.setdefault(n, {"hop": n, "ip": None, "sent": 0, "recv": 0, "last": None, "best": None, "worst": None,
                                    "rtts": [], "hostname": None})

    def snapshot(cycle: int, mode: str) -> dict:
        hops = []
        dest_hop = min((n for n, h in stats.items() if h["ip"] == target_ip), default=None)
        for n in sorted(stats):
            if dest_hop is not None and n > dest_hop:
                break  # probes with a higher TTL than needed also reach the destination: not separate hops
            h = stats[n]
            r = h["rtts"]
            jit = round(statistics.mean(abs(r[i] - r[i - 1]) for i in range(1, len(r))), 3) if len(r) >= 2 else None
            # a probe sent moments ago may still be in flight: do not count it as lost yet
            sent = h["sent"] - (1 if h.get("inflight") else 0)
            hops.append({"hop": n, "ip": h["ip"], "hostname": h["hostname"], "sent": sent, "recv": h["recv"],
                         "loss_pct": round(100 * max(0, sent - h["recv"]) / sent, 1) if sent > 0 else None,
                         "last_ms": h["last"], "avg_ms": round(statistics.mean(r), 3) if r else None, "best_ms": h["best"],
                         "worst_ms": h["worst"], "stdev_ms": round(statistics.pstdev(r), 3) if len(r) >= 2 else None, "jitter_ms": jit})
        return {"type": "cycle", "cycle": cycle, "mode": mode, "hops": hops}

    def record(h: dict, ms: float | None) -> None:
        h["sent"] += 1
        if ms is not None:
            h["recv"] += 1
            h["last"] = ms
            h["rtts"] = (h["rtts"] + [ms])[-500:]
            h["best"] = ms if h["best"] is None else min(h["best"], ms)
            h["worst"] = ms if h["worst"] is None else max(h["worst"], ms)

    if which("mtr"):
        argv = ["mtr", "--raw", "-n", "-c", str(cycles), "-i", f"{interval_s:g}", "-m", str(max_hops)]
        if family in {"4", "6"}:
            argv.append(f"-{family}")
        argv.append(target_ip)
        last_emit = time.monotonic()
        cycle = 0
        async for line in stream_cmd(argv, timeout=cycles * interval_s * 2 + 60):
            m = MTR_RAW.match(line)
            if not m:
                if line.strip():
                    yield {"type": "error", "message": line.strip()[:300]}
                continue
            kind, n, val = m.group(1), int(m.group(2)) + 1, m.group(3)
            h = hop(n)
            if kind == "h":
                h["ip"] = val
            elif kind == "x":
                h["sent"] += 1
                h["inflight"] = True
            elif kind == "p":
                ms = int(val) / 1000
                h["recv"] += 1
                h["inflight"] = False
                h["last"] = ms
                h["rtts"] = (h["rtts"] + [ms])[-500:]
                h["best"] = ms if h["best"] is None else min(h["best"], ms)
                h["worst"] = ms if h["worst"] is None else max(h["worst"], ms)
            if time.monotonic() - last_emit >= max(interval_s, 1.0):
                last_emit = time.monotonic()
                cycle += 1
                yield snapshot(cycle, "mtr")
        for h in stats.values():
            h["inflight"] = False  # mtr has exited: unanswered probes are lost
        yield {**snapshot(cycle + 1, "mtr"), "type": "done"}
        return
    tr = await traceroute(target_ip, target_ip, max_hops=max_hops, probes=1, timeout_s=1.0, family=family, resolve_names=False)
    if tr.get("error"):
        yield {"type": "error", "message": tr["error"]}
        return
    path = [h for h in tr["hops"]][: len(tr["hops"]) - tr.get("trailing_timeouts", 0) or None]
    if not path or target_ip not in (path[-1].get("ips") or []):
        path.append({"hop": (path[-1]["hop"] + 1) if path else 1, "ip": target_ip, "ips": [target_ip]})
    for p in path:
        hop(p["hop"])["ip"] = p.get("ip")
    names = await asyncio.gather(*(reverse_lookup(p["ip"], 1.0) if p.get("ip") else asyncio.sleep(0) for p in path))
    for p, nm in zip(path, names):
        stats[p["hop"]]["hostname"] = nm if isinstance(nm, str) else None
    for c in range(1, cycles + 1):
        started = time.monotonic()

        async def one(n: int, ip: str | None) -> None:
            if not ip:
                record(stats[n], None)
                return
            r = await ping(ip, count=1, timeout_s=min(2.0, max(interval_s, 0.5)), interval_s=0.2, family=family)
            record(stats[n], r["avg_ms"] if r["received"] else None)

        await asyncio.gather(*(one(n, h["ip"]) for n, h in stats.items()))
        yield snapshot(c, "traceroute+icmp")
        await asyncio.sleep(max(0.0, interval_s - (time.monotonic() - started)))
    yield {**snapshot(cycles, "traceroute+icmp"), "type": "done"}


# --------------------------------------------------------------------------- MTU
MTU_HINT = re.compile(r"mtu\s*=\s*(\d+)", re.I)


async def mtu_test(target_ip: str, family: str, max_mtu: int = 1500, timeout_s: float = 1.0) -> dict:
    """Path MTU discovery with DF-set ICMP echo (ping -M do) and a binary search on the payload size."""
    overhead = 28 if family == "4" else 48
    probes: list[dict] = []

    async def probe(payload: int) -> tuple[bool, int | None, str | None]:
        argv = ["ping", "-n", "-c", "1", "-W", f"{timeout_s:g}", "-M", "do", "-s", str(payload), f"-{family}", target_ip]
        r = await run_cmd(argv, timeout=timeout_s + 5)
        text = r.stdout + "\n" + r.stderr
        ok = bool(PING_LINE.search(r.stdout))
        hint = MTU_HINT.search(text)
        err = None
        if not ok:
            e = PING_ERR.search(text)
            err = (e.group(3).strip() if e else (r.stderr.strip().splitlines() or ["no reply"])[-1])[:200]
        probes.append({"size": payload + overhead, "payload": payload, "ok": ok, "error": err,
                       "hint_mtu": int(hint.group(1)) if hint else None})
        return ok, int(hint.group(1)) if hint else None, err

    started = time.perf_counter()
    base_ok, _, base_err = await probe(16)
    if not base_ok:
        return {"target": target_ip, "path_mtu": None, "probes": probes, "duration_ms": round((time.perf_counter() - started) * 1000, 1),
                "diagnosis": "The target does not answer ICMP echo even with a minimal packet, so the path MTU cannot be "
                             f"measured with ping ({base_err}). It may be down or filtering ICMP."}
    lo, hi = 16, max_mtu - overhead
    ok, hint, _ = await probe(hi)
    if ok:
        lo = hi
    else:
        if hint and overhead < hint < max_mtu:
            hi = min(hi, hint - overhead)
            ok2, _, _ = await probe(hi)
            if ok2:
                lo = hi
        while hi - lo > 1 and lo != hi:
            mid = (lo + hi) // 2
            ok, hint, _ = await probe(mid)
            if ok:
                lo = mid
            else:
                hi = mid if not (hint and hint - overhead < mid) else max(hint - overhead, lo + 1)
    path_mtu = lo + overhead
    local_err = next((p for p in probes if p["hint_mtu"] and "local error" in (p["error"] or "")), None)
    frag_msgs = [p for p in probes if p["hint_mtu"] and p is not local_err]
    silent = [p for p in probes if not p["ok"] and not p["hint_mtu"] and p["size"] > path_mtu]
    if path_mtu >= max_mtu:
        diag = f"Full {max_mtu}-byte packets pass with Don't Fragment set; no MTU restriction on this path."
    elif local_err and not frag_msgs:
        diag = (f"Path MTU is {path_mtu} bytes, limited by the monitoring host's own outgoing interface (MTU {local_err['hint_mtu']}). "
                "Hops beyond it could not be tested with larger packets.")
    elif frag_msgs:
        diag = (f"Path MTU is {path_mtu} bytes. A hop reported 'fragmentation needed' (MTU {frag_msgs[-1]['hint_mtu']}), "
                "typical of PPPoE (1492), VPN or tunnel links.")
    elif silent:
        diag = (f"Path MTU is {path_mtu} bytes. Larger packets were dropped silently without an ICMP 'fragmentation needed' "
                "reply, which points to a PMTUD black hole: TCP sessions may stall on large transfers unless MSS clamping is configured.")
    else:
        diag = f"Path MTU is {path_mtu} bytes."
    return {"target": target_ip, "family": family, "path_mtu": path_mtu, "max_payload": lo, "overhead": overhead, "tested_max": max_mtu,
            "probes": probes, "diagnosis": diag, "duration_ms": round((time.perf_counter() - started) * 1000, 1)}


# --------------------------------------------------------------------------- TLS / HTTP / SSH / WoL / DNS compare
async def tls_check(host: str, ip: str, port: int, server_name: str | None, timeout_s: float = 5.0) -> dict:
    """Two handshakes: one verifying chain and hostname, one unverified to read the certificate anyway."""
    sni = server_name or (host if not _is_ip(host) else None)
    out: dict = {"host": host, "resolved_ip": ip, "port": port, "server_name": sni, "connected": False, "verified": False,
                 "verify_error": None}
    started = time.perf_counter()
    try:
        _, w = await asyncio.wait_for(asyncio.open_connection(ip, port, ssl=ssl.create_default_context(), server_hostname=sni), timeout_s)
        out["verified"] = True
        w.close()
    except ssl.SSLCertVerificationError as e:
        out["verify_error"] = e.verify_message or str(e)
    except (ssl.SSLError, OSError, asyncio.TimeoutError):
        pass  # reported by the second handshake below
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        t0 = time.perf_counter()
        _, w = await asyncio.wait_for(asyncio.open_connection(ip, port, ssl=ctx, server_hostname=sni), timeout_s)
        out["handshake_ms"] = round((time.perf_counter() - t0) * 1000, 2)
        so = w.get_extra_info("ssl_object")
        der = so.getpeercert(binary_form=True)
        out["protocol"], out["cipher"] = so.version(), (so.cipher() or [None])[0]
        try:
            out["chain_length"] = len(so.get_unverified_chain() or []) or None
        except AttributeError:
            out["chain_length"] = None
        w.close()
        out["connected"] = True
        from .portscan import _cert_info

        cert = _cert_info(None, der)
        out["certificate"] = cert
        if cert.get("days_left") is not None:
            out["expired"] = cert["days_left"] < 0
        if sni:
            out["hostname_match"] = _match_host(sni, cert.get("san") or [], cert.get("subject") or "")
    except asyncio.TimeoutError:
        out["error"] = f"No TLS handshake within {timeout_s:g}s"
    except ConnectionRefusedError:
        out["error"] = "Connection refused: nothing listening on this port"
    except (ssl.SSLError, OSError) as e:
        out["error"] = (getattr(e, "strerror", None) or str(e) or "TLS handshake failed")[:300]
    out["duration_ms"] = round((time.perf_counter() - started) * 1000, 1)
    out["status"] = "expired" if out.get("expired") else ("valid" if out["verified"] else ("untrusted" if out["connected"] else "failed"))
    return out


def _is_ip(v: str) -> bool:
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


def _match_host(name: str, san: list[str], subject: str) -> bool:
    name = name.lower().rstrip(".")
    cands = [s.lower() for s in san] or [m.group(1).lower() for m in re.finditer(r"CN=([^,]+)", subject)]
    for c in cands:
        if c == name or (c.startswith("*.") and name.endswith(c[1:]) and name.count(".") == c.count(".")):
            return True
    return False


async def http_diagnose(url: str, validate_host, timeout_s: float, verify_tls: bool, method: str = "GET", max_redirects: int = 10) -> dict:
    """HTTP/HTTPS check following redirects manually so every hop is validated and timed."""
    from urllib.parse import urljoin, urlsplit

    chain = []
    current = url
    started = time.perf_counter()
    out: dict = {"url": url}
    async with httpx.AsyncClient(verify=verify_tls, timeout=timeout_s, follow_redirects=False, trust_env=False) as c:
        for _ in range(max_redirects + 1):
            parts = urlsplit(current)
            if parts.scheme not in ("http", "https") or not parts.hostname:
                out["error"] = f"Unsupported URL {current}"
                break
            await validate_host(parts.hostname)
            t0 = time.perf_counter()
            try:
                resp = await c.request(method, current, headers={"User-Agent": "NexTrace-Diagnostics/1.0"})
            except httpx.TimeoutException:
                out["error"] = f"Timed out after {timeout_s:g}s ({current})"
                break
            except httpx.HTTPError as e:
                msg = str(e) or e.__class__.__name__
                out["error"] = ("TLS verification failed: " if "CERTIFICATE_VERIFY_FAILED" in msg else "") + msg[:300]
                break
            ms = round((time.perf_counter() - t0) * 1000, 2)
            hop = {"url": current, "status": resp.status_code, "reason": resp.reason_phrase, "response_ms": ms,
                   "http_version": resp.http_version, "location": resp.headers.get("location")}
            chain.append(hop)
            if resp.is_redirect and resp.headers.get("location"):
                current = urljoin(current, resp.headers["location"])
                continue
            body = resp.content[:262144]
            m = re.search(rb"<title[^>]*>(.*?)</title>", body, re.I | re.S)
            out.update(status=resp.status_code, reason=resp.reason_phrase, final_url=current, http_version=resp.http_version,
                       headers=dict(resp.headers), content_length=len(resp.content), content_type=resp.headers.get("content-type"),
                       title=re.sub(r"\s+", " ", m.group(1).decode("utf-8", "replace")).strip()[:200] if m else None,
                       response_ms=ms)
            break
        else:
            out["error"] = f"More than {max_redirects} redirects"
    out["redirects"] = chain
    out["redirect_count"] = max(len(chain) - 1, 0)
    out["total_ms"] = round((time.perf_counter() - started) * 1000, 2)
    out["ok"] = out.get("status") is not None and 200 <= out["status"] < 400 and not out.get("error")
    final = out.get("final_url") or current
    fp = urlsplit(final)
    if fp.scheme == "https" and fp.hostname:
        try:
            ip = (await validate_host(fp.hostname))
            out["tls"] = await tls_check(fp.hostname, ip, fp.port or 443, None, timeout_s)
        except Exception as e:  # noqa: BLE001
            out["tls"] = {"error": str(e)[:200]}
    return out


async def ssh_check(host: str, ip: str, port: int, timeout_s: float) -> dict:
    started = time.perf_counter()
    out: dict = {"host": host, "resolved_ip": ip, "port": port, "reachable": False, "banner": None}
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout_s)
    except asyncio.TimeoutError:
        out.update(status="filtered/timeout", error=f"No TCP answer within {timeout_s:g}s")
        return out
    except ConnectionRefusedError:
        out.update(status="closed", error="Connection refused: host reachable, nothing listening on this port")
        return out
    except OSError as e:
        out.update(status="error", error=e.strerror or str(e))
        return out
    out["connect_ms"] = round((time.perf_counter() - started) * 1000, 2)
    out["reachable"] = True
    try:
        data = await asyncio.wait_for(r.readline(), timeout_s)
        banner = data.decode("latin-1", errors="replace").strip()
        out["banner"] = banner[:255] or None
        out["banner_ms"] = round((time.perf_counter() - started) * 1000, 2)
        m = re.match(r"SSH-([\d.]+)-(\S+)\s*(.*)", banner)
        if m:
            out.update(status="ssh", protocol_version=m.group(1), software=m.group(2), comments=m.group(3) or None)
            if m.group(1) not in ("2.0", "1.99"):
                out["warning"] = f"Server offers SSH protocol {m.group(1)}"
        else:
            out.update(status="open (not SSH)", error="The port answered but did not send an SSH identification string")
    except asyncio.TimeoutError:
        out.update(status="open (no banner)", error=f"TCP connected but no SSH banner within {timeout_s:g}s")
    finally:
        w.close()
    return out


def wol_packet(mac: str) -> bytes:
    b = bytes.fromhex(mac.replace(":", ""))
    return b"\xff" * 6 + b * 16


async def send_wol(mac: str, broadcast: str, port: int, count: int = 3) -> dict:
    pkt = wol_packet(mac)
    loop = asyncio.get_running_loop()

    def send() -> int:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            n = 0
            for _ in range(count):
                n += s.sendto(pkt, (broadcast, port))
            return n
        finally:
            s.close()

    sent = await loop.run_in_executor(None, send)
    return {"mac": mac, "broadcast": broadcast, "port": port, "packets": count, "bytes_sent": sent, "payload_bytes": len(pkt),
            "note": "Wake-on-LAN is fire-and-forget: there is no reply. Check the device with ping in a minute."}


async def dns_compare(name: str, rtype: str, servers: list[str], timeout_s: float) -> dict:
    results = await asyncio.gather(*(dns_lookup(name, rtype, s, timeout_s) for s in servers))
    sets = {}
    for s, r in zip(servers, results):
        sets[s] = sorted(rec["value"] for rec in r["records"] if rec["type"] == rtype)
    distinct = {tuple(v) for v in sets.values() if v}
    ok = [r for r in results if r["status"] in ("NOERROR", "NXDOMAIN", "NOANSWER")]
    fastest = min(ok, key=lambda r: r["response_ms"])["server"] if ok else None
    return {"name": name, "type": rtype, "results": results, "consistent": len(distinct) <= 1,
            "distinct_answers": len(distinct), "fastest": fastest}
