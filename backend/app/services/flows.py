"""Flow collector: NetFlow v5, NetFlow v9, IPFIX and sFlow v5 over UDP.

This is the only source of *per-device* traffic in NexTrace for devices without their own
interface counters. It is disabled by default (Settings > Flows) because it needs a router
or switch configured to export flows to the NexTrace host.

Records are aggregated in memory per minute by (exporter, src, dst, protocol, service port)
and flushed to `flow_minutes`. sFlow samples are scaled by the sampling rate the agent
reports; NetFlow v5 is scaled by the header sampling interval when present. Aggregation uses
the arrival minute, so a long-lived flow exported on an active timeout is booked when it
arrives.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import socket
import struct
import time
from collections import defaultdict
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import FlowExporter, FlowMinute

log = logging.getLogger("nextrace.flows")

F_BYTES, F_PKTS, F_PROTO, F_SPORT, F_SRC4, F_DPORT, F_DST4, F_SRC6, F_DST6 = 1, 2, 4, 7, 8, 11, 12, 27, 28
F_OUT_BYTES, F_OUT_PKTS, F_SAMPLING, F_SAMPLING_IPFIX = 23, 24, 34, 305


def service_port(proto: int, sport: int, dport: int) -> int:
    """The well-known side of a conversation (e.g. 443 for a browser talking to a web server)."""
    if proto not in (6, 17, 132) or not (sport or dport):
        return 0
    if not sport or not dport:
        return sport or dport
    if dport < 1024 and (sport >= 1024 or dport <= sport):
        return dport
    if sport < 1024:
        return sport
    return min(sport, dport)


# --------------------------------------------------------------------------- NetFlow v5
def parse_v5(data: bytes) -> tuple[list[dict], int | None]:
    if len(data) < 24:
        raise ValueError("short NetFlow v5 header")
    version, count = struct.unpack("!HH", data[:4])
    if count > 30:  # NetFlow v5 carries at most 30 records per datagram
        raise ValueError(f"NetFlow v5 header claims {count} records (max 30)")
    sampling = struct.unpack("!H", data[22:24])[0] & 0x3FFF
    rate = sampling if sampling > 1 else 1
    recs = []
    for i in range(count):
        off = 24 + i * 48
        if off + 48 > len(data):
            break
        r = data[off:off + 48]
        src, dst = socket.inet_ntoa(r[0:4]), socket.inet_ntoa(r[4:8])
        pkts, octets = struct.unpack("!II", r[16:24])
        sport, dport = struct.unpack("!HH", r[32:36])
        proto = r[38]
        recs.append({"src": src, "dst": dst, "proto": proto, "sport": sport, "dport": dport, "bytes": octets * rate, "packets": pkts * rate})
    return recs, rate if sampling > 1 else None


# --------------------------------------------------------------------------- NetFlow v9 / IPFIX
class TemplateCache:
    def __init__(self) -> None:
        self.t: dict[tuple, list[tuple[int, int]]] = {}
        self.sampling: dict[tuple, int] = {}
        self.missing = 0  # data sets dropped because their template has not arrived yet


def _read_fields(rec: bytes, fields: list[tuple[int, int]]) -> tuple[dict, int]:
    out: dict = {}
    off = 0
    for ftype, flen in fields:
        if flen == 65535:  # IPFIX variable length
            if off >= len(rec):
                raise ValueError("truncated")
            flen = rec[off]
            off += 1
            if flen == 255:
                flen = struct.unpack("!H", rec[off:off + 2])[0]
                off += 2
        v = rec[off:off + flen]
        if len(v) < flen:
            raise ValueError("truncated")
        off += flen
        if ftype in (F_SRC4, F_DST4) and flen == 4:
            out[ftype] = socket.inet_ntoa(v)
        elif ftype in (F_SRC6, F_DST6) and flen == 16:
            out[ftype] = str(ipaddress.IPv6Address(v))
        elif ftype in (F_BYTES, F_PKTS, F_PROTO, F_SPORT, F_DPORT, F_OUT_BYTES, F_OUT_PKTS, F_SAMPLING, F_SAMPLING_IPFIX) and flen <= 8:
            out[ftype] = int.from_bytes(v, "big")
    return out, off


def _record(f: dict, rate: int) -> dict | None:
    src, dst = f.get(F_SRC4) or f.get(F_SRC6), f.get(F_DST4) or f.get(F_DST6)
    if not src or not dst:
        return None
    rate = f.get(F_SAMPLING) or f.get(F_SAMPLING_IPFIX) or rate  # per-record sampling interval when exported
    b = f.get(F_BYTES) or f.get(F_OUT_BYTES) or 0
    p = f.get(F_PKTS) or f.get(F_OUT_PKTS) or 0
    return {"src": src, "dst": dst, "proto": f.get(F_PROTO, 0), "sport": f.get(F_SPORT, 0), "dport": f.get(F_DPORT, 0),
            "bytes": b * rate, "packets": p * rate}


def parse_v9_ipfix(data: bytes, exporter: str, cache: TemplateCache) -> tuple[list[dict], str]:
    version = struct.unpack("!H", data[:2])[0]
    if version == 9:
        if len(data) < 20:
            raise ValueError("short NetFlow v9 header")
        domain = struct.unpack("!I", data[16:20])[0]
        off, end, tmpl_id, opt_id = 20, len(data), 0, 1
    else:
        if len(data) < 16:
            raise ValueError("short IPFIX header")
        length = struct.unpack("!H", data[2:4])[0]
        domain = struct.unpack("!I", data[12:16])[0]
        off, end, tmpl_id, opt_id = 16, min(length, len(data)), 2, 3
    recs: list[dict] = []
    while off + 4 <= end:
        set_id, set_len = struct.unpack("!HH", data[off:off + 4])
        if set_len < 4:
            break
        body = data[off + 4:off + set_len]
        off += set_len
        if set_id == tmpl_id:
            p = 0
            while p + 4 <= len(body):
                tid, count = struct.unpack("!HH", body[p:p + 4])
                p += 4
                fields = []
                for _ in range(count):
                    ftype, flen = struct.unpack("!HH", body[p:p + 4])
                    p += 4
                    if version == 10 and ftype & 0x8000:
                        ftype &= 0x7FFF
                        p += 4  # enterprise number: enterprise-specific fields are skipped by type id collision guard below
                        ftype = 0x10000 + ftype
                    fields.append((ftype, flen))
                if tid >= 256:
                    cache.t[(exporter, domain, tid)] = fields
        elif set_id == opt_id:
            continue  # options templates (sampling configuration) are not required for byte counts
        elif set_id >= 256:
            fields = cache.t.get((exporter, domain, set_id))
            if not fields:
                cache.missing += 1
                continue  # data before its template: dropped until the exporter re-sends templates
            rate = cache.sampling.get((exporter, domain), 1)
            minlen = sum(1 if l == 65535 else l for _, l in fields)
            p = 0
            while len(body) - p >= max(minlen, 1):
                try:
                    f, used = _read_fields(body[p:], fields)
                except ValueError:
                    break
                p += used
                if used == 0:
                    break
                r = _record(f, rate)
                if r:
                    recs.append(r)
    return recs, ("netflow9" if version == 9 else "ipfix")


# --------------------------------------------------------------------------- sFlow v5
def _parse_header(hdr: bytes) -> dict | None:
    if len(hdr) < 14:
        return None
    et = struct.unpack("!H", hdr[12:14])[0]
    off = 14
    while et in (0x8100, 0x88A8) and len(hdr) >= off + 4:
        et = struct.unpack("!H", hdr[off + 2:off + 4])[0]
        off += 4
    if et == 0x0800 and len(hdr) >= off + 20:
        ihl = (hdr[off] & 0x0F) * 4
        proto = hdr[off + 9]
        src, dst = socket.inet_ntoa(hdr[off + 12:off + 16]), socket.inet_ntoa(hdr[off + 16:off + 20])
        l4 = off + ihl
    elif et == 0x86DD and len(hdr) >= off + 40:
        proto = hdr[off + 6]
        src = str(ipaddress.IPv6Address(hdr[off + 8:off + 24]))
        dst = str(ipaddress.IPv6Address(hdr[off + 24:off + 40]))
        l4 = off + 40
    else:
        return None
    sport = dport = 0
    if proto in (6, 17, 132) and len(hdr) >= l4 + 4:
        sport, dport = struct.unpack("!HH", hdr[l4:l4 + 4])
    return {"src": src, "dst": dst, "proto": proto, "sport": sport, "dport": dport}


def parse_sflow(data: bytes) -> tuple[list[dict], int | None, str | None]:
    def u32(o: int) -> int:
        return struct.unpack("!I", data[o:o + 4])[0]

    if len(data) < 28 or u32(0) != 5:
        raise ValueError("not sFlow v5")
    atype = u32(4)
    if atype == 1:
        agent, off = socket.inet_ntoa(data[8:12]), 12
    elif atype == 2:
        agent, off = str(ipaddress.IPv6Address(data[8:24])), 24
    else:
        raise ValueError("bad agent address type")
    off += 12  # sub agent, sequence, uptime
    nsamples = u32(off)
    off += 4
    recs: list[dict] = []
    last_rate = None
    for _ in range(nsamples):
        if off + 8 > len(data):
            break
        fmt, slen = u32(off), u32(off + 4)
        body = off + 8
        off = body + slen
        if fmt & 0xFFF not in (1, 3) or fmt >> 12 != 0:
            continue  # counter samples and enterprise formats are not flow data
        if fmt & 0xFFF == 1:
            rate, nrec, p = u32(body + 8), u32(body + 28), body + 32
        else:
            rate, nrec, p = u32(body + 12), u32(body + 40), body + 44
        rate = max(rate, 1)
        last_rate = rate
        for _ in range(nrec):
            if p + 8 > len(data):
                break
            rfmt, rlen = u32(p), u32(p + 4)
            rb = p + 8
            p = rb + rlen
            if rfmt == 1:  # raw packet header
                proto_hdr, frame_len, hlen = u32(rb), u32(rb + 4), u32(rb + 12)
                if proto_hdr != 1:
                    continue
                parsed = _parse_header(data[rb + 16:rb + 16 + hlen])
                if parsed:
                    parsed.update(bytes=frame_len * rate, packets=rate)
                    recs.append(parsed)
            elif rfmt == 3 and rlen >= 32:  # sampled IPv4
                length, proto = u32(rb), u32(rb + 4)
                src, dst = socket.inet_ntoa(data[rb + 8:rb + 12]), socket.inet_ntoa(data[rb + 12:rb + 16])
                recs.append({"src": src, "dst": dst, "proto": proto, "sport": u32(rb + 16), "dport": u32(rb + 20),
                             "bytes": length * rate, "packets": rate})
    return recs, last_rate, agent


# --------------------------------------------------------------------------- collector
RECEIVING_WINDOW_S = 300        # a listener with a datagram in the last 5 minutes is "receiving"
RETRY_BACKOFF_S = (15, 30, 60, 120, 300, 600)
MAX_TRACKED_EXPORTERS = 256     # bounded memory: the in-memory exporter table never grows past this
MAX_AGG_KEYS = 200_000          # bounded memory: aggregation keys held between flushes

WILDCARDS = {"0.0.0.0", "::"}


def local_addresses() -> list[str]:
    """IP addresses that exist in *this process's* network namespace.

    In a host-networked container these are the host's addresses; in a bridge-networked container
    they are the container's own (172.x) addresses. The host's LAN IP is not among them in bridge mode,
    which is the classic cause of ``[Errno 99] Cannot assign requested address``.
    """
    try:
        import psutil

        out = set()
        for addrs in psutil.net_if_addrs().values():
            for a in addrs:
                if a.family in (socket.AF_INET, socket.AF_INET6):
                    out.add(a.address.split("%")[0])
        return sorted(out)
    except Exception:  # noqa: BLE001
        return []


def explain_bind_error(e: OSError, bind: str, port: int) -> str:
    import errno

    if e.errno == errno.EADDRNOTAVAIL:
        return (f"Cannot listen on udp/{bind}:{port}: {bind} is not assigned to any interface in the worker's network namespace "
                f"([Errno 99]). Inside a Docker bridge network the host's LAN IP does not exist; use 0.0.0.0 (all interfaces).")
    if e.errno == errno.EADDRINUSE:
        return (f"Cannot listen on udp/{bind}:{port}: the port is already in use (another NexTrace worker or another flow "
                f"collector such as nfcapd/pmacct/softflowd on this host).")
    if e.errno == errno.EACCES:
        return f"Cannot listen on udp/{bind}:{port}: permission denied."
    return f"Cannot listen on udp/{bind}:{port}: {e}"


def exporter_allowed(addr: str, allowed: list[str]) -> bool:
    if not allowed:
        return True
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    for a in allowed:
        try:
            if ip in ipaddress.ip_network(a, strict=False):
                return True
        except ValueError:
            continue
    return False


class _Proto(asyncio.DatagramProtocol):
    def __init__(self, collector: "FlowCollector", kind: str):
        self.c, self.kind = collector, kind

    def datagram_received(self, data: bytes, addr) -> None:
        self.c.handle(data, addr[0], self.kind)

    def error_received(self, exc: Exception) -> None:  # ICMP errors etc.; never fatal for a listener
        self.c.note_error(f"{self.kind} socket error: {exc}")


class _Listener:
    def __init__(self, kind: str, port: int):
        self.kind, self.port = kind, port
        self.transport: asyncio.DatagramTransport | None = None
        self.state = "starting"          # starting | listening | error
        self.error: str | None = None
        self.started_at: float | None = None
        self.failures = 0
        self.next_retry = 0.0
        self.packets = 0
        self.last_packet: float | None = None

    def health(self, now: float) -> str:
        if self.state != "listening":
            return self.state
        if self.last_packet is None:
            return "waiting_for_exporters"
        return "receiving" if now - self.last_packet <= RECEIVING_WINDOW_S else "listening"


class FlowCollector:
    """Owns the NetFlow/IPFIX and sFlow UDP sockets of one worker process.

    ``ensure(cfg)`` is idempotent and safe to call every few seconds: it (re)binds only when the
    configuration changed or a failed listener's retry time has come, always closing old sockets
    first, so a configuration change never leaves a duplicate listener behind. Sockets are bound
    without SO_REUSEPORT, so a second collector on the same port fails loudly instead of silently
    splitting the traffic.
    """

    def __init__(self, session_factory):
        self.sf = session_factory
        self.cache = TemplateCache()
        self.listeners: dict[str, _Listener] = {}
        self.agg: dict[tuple, list[int]] = defaultdict(lambda: [0, 0, 0])
        self.exporters: dict[str, dict] = {}      # since last flush (database increments)
        self.seen: dict[str, dict] = {}           # since worker start (health view), bounded
        self.config: tuple | None = None
        self.bind: str | None = None
        self.enabled = False
        self.allowed: list[str] = []
        # counters since worker start
        self.packets_total = 0
        self.records_total = 0
        self.invalid_packets = 0                  # not a flow datagram at all (bad version, too short, wrong port)
        self.decode_errors = 0                    # right protocol, but malformed/truncated content
        self.missing_template = 0                 # NetFlow v9/IPFIX data sets received before their template
        self.rejected_packets = 0                 # from exporters outside the allow-list
        self.dropped_records = 0                  # aggregation table full (bounded memory)
        self.restart_count = 0
        self.last_packet: float | None = None
        self.last_error: str | None = None
        self.last_error_at: float | None = None
        self.last_decode_error: str | None = None

    # Back-compat for code/tests that read these attributes.
    @property
    def errors(self) -> int:
        return self.invalid_packets + self.decode_errors

    @property
    def listening(self) -> list[str]:
        return [f"{l.kind} udp/{self.bind}:{l.port}" for l in self.listeners.values() if l.state == "listening"]

    def note_error(self, msg: str) -> None:
        self.last_error, self.last_error_at = msg[:300], time.time()

    # ------------------------------------------------------------------ packet path
    def handle(self, data: bytes, src: str, kind: str) -> None:
        now = time.time()
        self.packets_total += 1
        self.last_packet = now
        lst = self.listeners.get(kind)
        if lst:
            lst.packets += 1
            lst.last_packet = now
        if not exporter_allowed(src, self.allowed):
            self.rejected_packets += 1
            return
        try:
            if kind == "sflow":
                if len(data) < 4 or struct.unpack("!I", data[:4])[0] != 5:
                    self.invalid_packets += 1
                    self.last_decode_error = f"{src}: not an sFlow v5 datagram on the sFlow port"
                    return
                recs, rate, agent = parse_sflow(data)
                proto = "sflow5"
                exporter = agent or src
            else:
                version = struct.unpack("!H", data[:2])[0] if len(data) >= 2 else 0
                exporter, rate = src, None
                if version == 5:
                    recs, rate = parse_v5(data)
                    proto = "netflow5"
                elif version in (9, 10):
                    before = self.cache.missing
                    recs, proto = parse_v9_ipfix(data, src, self.cache)
                    self.missing_template += self.cache.missing - before
                else:
                    self.invalid_packets += 1
                    self.last_decode_error = f"{src}: unsupported flow version {version} on the NetFlow/IPFIX port"
                    return
        except (ValueError, struct.error, OSError, IndexError) as e:
            self.decode_errors += 1
            self.last_decode_error = f"{src}: {e}"[:200]
            return
        self.records_total += len(recs)
        minute = int(now // 60 * 60)
        ex = self.exporters.setdefault(exporter, {"protocol": proto, "packets": 0, "flows": 0, "rate": None})
        ex["protocol"] = proto
        ex["packets"] += 1
        ex["flows"] += len(recs)
        if rate:
            ex["rate"] = rate
        if exporter in self.seen or len(self.seen) < MAX_TRACKED_EXPORTERS:
            sx = self.seen.setdefault(exporter, {"protocol": proto, "packets": 0, "records": 0, "first_seen": now, "source_ip": src})
            sx.update(protocol=proto, last_seen=now, source_ip=src)
            sx["packets"] += 1
            sx["records"] += len(recs)
        for r in recs:
            key = (minute, exporter, r["src"], r["dst"], int(r["proto"]), service_port(int(r["proto"]), int(r["sport"]), int(r["dport"])))
            if key not in self.agg and len(self.agg) >= MAX_AGG_KEYS:
                self.dropped_records += 1
                continue
            a = self.agg[key]
            a[0] += int(r["bytes"])
            a[1] += int(r["packets"])
            a[2] += 1

    # ------------------------------------------------------------------ lifecycle
    async def ensure(self, cfg: dict) -> None:
        self.allowed = list(cfg.get("allowed_exporters") or [])
        want = (bool(cfg.get("enabled")), str(cfg.get("bind_address") or "0.0.0.0"), int(cfg.get("netflow_port") or 2055),
                int(cfg.get("sflow_port") or 6343))
        if want != self.config:
            await self.stop()
            self.config = want
            self.enabled, self.bind = want[0], want[1]
            self.last_error = self.last_error_at = None
            if not self.enabled:
                return
            if want[2] == want[3]:
                self.note_error(f"NetFlow/IPFIX and sFlow cannot share udp/{want[2]}; choose different ports.")
                return
            self.listeners = {"netflow": _Listener("netflow", want[2]), "sflow": _Listener("sflow", want[3])}
        if not self.enabled:
            return
        now = time.monotonic()
        for lst in self.listeners.values():
            if lst.transport is None and now >= lst.next_retry:
                await self._bind(lst)
        if all(l.state == "listening" for l in self.listeners.values()):
            self.last_error = self.last_error_at = None  # a recovered listener clears the old error

    async def _bind(self, lst: _Listener) -> None:
        loop = asyncio.get_running_loop()
        lst.state, lst.error = "starting", None
        try:
            family = socket.AF_INET6 if ":" in (self.bind or "") else socket.AF_INET
            t, _ = await loop.create_datagram_endpoint(lambda k=lst.kind: _Proto(self, k), local_addr=(self.bind, lst.port), family=family)
        except OSError as e:
            lst.failures += 1
            lst.state, lst.error = "error", explain_bind_error(e, self.bind or "", lst.port)
            delay = RETRY_BACKOFF_S[min(lst.failures - 1, len(RETRY_BACKOFF_S) - 1)]
            lst.next_retry = time.monotonic() + delay
            self.note_error(lst.error)
            log.error("%s (retrying in %ss)", lst.error, delay)
            return
        try:  # a larger receive buffer absorbs export bursts; the kernel caps it at net.core.rmem_max
            t.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        except OSError:
            pass
        lst.transport, lst.state, lst.started_at = t, "listening", time.time()
        self.restart_count += 1
        log.info("flow collector listening for %s on udp/%s:%s", lst.kind, self.bind, lst.port)

    async def stop(self) -> None:
        for lst in self.listeners.values():
            if lst.transport is not None:
                lst.transport.close()
                lst.transport = None
        self.listeners = {}
        await asyncio.sleep(0)  # let the loop process the closes before a rebind on the same port

    # ------------------------------------------------------------------ persistence
    async def flush(self) -> int:
        if not self.agg and not self.exporters:
            return 0
        agg, self.agg = self.agg, defaultdict(lambda: [0, 0, 0])
        exporters, self.exporters = self.exporters, {}
        now = datetime.now(timezone.utc)
        async with self.sf() as db:
            ids = await upsert_exporters(db, exporters, now)
            rows = [dict(ts=datetime.fromtimestamp(k[0], timezone.utc), exporter_id=ids[k[1]], src_ip=k[2], dst_ip=k[3],
                         protocol=k[4], port=k[5], bytes=v[0], packets=v[1], flows=v[2]) for k, v in agg.items() if k[1] in ids]
            for i in range(0, len(rows), 1000):
                stmt = insert(FlowMinute).values(rows[i:i + 1000])
                await db.execute(stmt.on_conflict_do_update(
                    constraint="uq_flow_minute",
                    set_={"bytes": FlowMinute.bytes + stmt.excluded.bytes, "packets": FlowMinute.packets + stmt.excluded.packets,
                          "flows": FlowMinute.flows + stmt.excluded.flows}))
            await db.commit()
        return len(rows)

    # ------------------------------------------------------------------ health
    def health(self) -> str:
        """disabled | starting | error | waiting_for_exporters | listening | receiving"""
        if not self.enabled:
            return "disabled"
        if not self.listeners:
            return "error" if self.last_error else "starting"
        now = time.time()
        states = [l.health(now) for l in self.listeners.values()]
        if "error" in states:
            return "error"
        if "starting" in states:
            return "starting"
        if "receiving" in states:
            return "receiving"
        if "listening" in states:
            return "listening"
        return "waiting_for_exporters"

    def status(self) -> dict:
        def iso(ts: float | None) -> str | None:
            return datetime.fromtimestamp(ts, timezone.utc).isoformat() if ts else None

        now = time.time()
        return {
            "health": self.health(),
            "enabled": self.enabled,
            "bind_address": self.bind,
            "listeners": [{"kind": l.kind, "protocols": "NetFlow v5/v9, IPFIX" if l.kind == "netflow" else "sFlow v5", "port": l.port,
                           "state": l.health(now), "error": l.error, "since": iso(l.started_at), "packets": l.packets,
                           "last_packet": iso(l.last_packet), "failures": l.failures} for l in self.listeners.values()],
            "listening": self.listening,
            "packets_total": self.packets_total,
            "records_total": self.records_total,
            "invalid_packets": self.invalid_packets,
            "decode_errors": self.decode_errors,
            "missing_template": self.missing_template,
            "rejected_packets": self.rejected_packets,
            "dropped_records": self.dropped_records,
            "errors": self.errors,
            "last_packet": iso(self.last_packet),
            "last_error": self.last_error,
            "last_error_at": iso(self.last_error_at),
            "last_decode_error": self.last_decode_error,
            "restart_count": self.restart_count,
            "exporters": [{"address": a, **{k: (iso(v) if k in ("first_seen", "last_seen") else v) for k, v in st.items()}}
                          for a, st in sorted(self.seen.items(), key=lambda kv: -kv[1].get("last_seen", 0))],
            "available_addresses": local_addresses(),
        }


async def upsert_exporters(db: AsyncSession, exporters: dict[str, dict], now: datetime) -> dict[str, int]:
    ids: dict[str, int] = {}
    for addr, st in exporters.items():
        ex = (await db.execute(select(FlowExporter).where(FlowExporter.address == addr))).scalar_one_or_none()
        if ex is None:
            ex = FlowExporter(address=addr, protocol=st["protocol"], first_seen=now, last_seen=now, packets=0, flows=0)
            db.add(ex)
            await db.flush()
        ex.protocol, ex.last_seen = st["protocol"], now
        ex.packets = (ex.packets or 0) + st["packets"]
        ex.flows = (ex.flows or 0) + st["flows"]
        if st.get("rate"):
            ex.sampling_rate = st["rate"]
        ids[addr] = ex.id
    return ids
