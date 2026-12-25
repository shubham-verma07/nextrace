"""Network discovery engine.

Methods (each optional, configured per scan):
  arp   - active ARP sweep via raw socket (directly connected IPv4 subnets only)
  icmp  - ping sweep (rate limited, bounded concurrency)
  nmap  - `nmap -sn` host discovery (ARP/ICMP/TCP probes) when nmap is installed
  tcp   - TCP connect probes to a small port list (finds hosts that drop ICMP)
  dns   - reverse DNS (PTR)
  mdns  - multicast DNS reverse lookup (224.0.0.251:5353)
  snmp  - sysName/sysDescr/sysObjectID using configured SNMP credentials
  dhcp  - local DHCP lease files (dnsmasq / ISC dhcpd), when configured, plus DHCP client broadcasts heard
          passively on the LAN interface (services/passive.py)
Scan modes: ``full`` probes every address of the range; ``incremental`` repeats the cheap layer-2 ARP sweep over
the range but only deep-probes (ICMP/TCP/names/SNMP) new hosts and hosts seen in the last 7 days.
Only the monitoring host's physical LAN interfaces are used; Docker bridges and VPN tunnels are ignored.
After the probe phase the results are merged into the IPAM inventory, IP history,
conflict table and (optionally) the device inventory.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

import dns.message
import dns.query
import dns.rdatatype
import dns.reversename
from sqlalchemy import func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import get_settings
from ..models import (
    Device,
    DeviceHistory,
    DiscoveredHost,
    DiscoveryScan,
    IPAddress,
    IPConflict,
    IPHistory,
    PassiveObservation,
    SNMPCredential,
    Subnet,
)
from . import arpscan, diagnostics, fingerprint, identity, netinfo, oui, snmp
from .alerting import emit_event, raise_alert, resolve_alert
from .proc import run_cmd, which
from .settings_store import get_section
from .validation import normalize_mac, validate_scan_range

log = logging.getLogger("nextrace.discovery")


@dataclass
class HostResult:
    ip: str
    macs: list[str] = field(default_factory=list)
    hostname: str | None = None
    hostname_source: str | None = None
    vendor: str | None = None
    response_ms: float | None = None
    sources: set[str] = field(default_factory=set)
    open_ports: list[int] = field(default_factory=list)
    snmp: dict | None = None
    dhcp: bool = False
    device_type: str = "unknown"
    type_reason: str | None = None
    type_confidence: int | None = None
    os_family: str | None = None
    ttl: int | None = None

    def add_mac(self, mac: str | None) -> None:
        m = normalize_mac(mac)
        if m and m not in self.macs:
            self.macs.append(m)


class ScanCancelled(Exception):
    pass


class RateLimiter:
    def __init__(self, rate: float):
        self.interval = 1.0 / max(rate, 1)
        self._next = time.monotonic()
        self._lock = asyncio.Lock()

    async def wait(self) -> None:
        async with self._lock:
            now = time.monotonic()
            if self._next > now:
                await asyncio.sleep(self._next - now)
            self._next = max(self._next, now) + self.interval


# --------------------------------------------------------------------------- classification
VENDOR_TYPES = [
    (("synology", "qnap", "western digital", "buffalo", "drobo", "asustor", "netgear readynas"), "nas"),
    (("brother", "canon", "epson", "lexmark", "kyocera", "xerox", "ricoh", "konica", "zebra", "sharp corporation"), "printer"),
    (("espressif", "tuya", "shelly", "sonoff", "itead", "philips lighting", "signify", "nest labs", "ring llc", "wyze", "ecobee"), "iot"),
    (("fortinet", "palo alto", "sonicwall", "watchguard", "check point", "sophos"), "firewall"),
    (("cisco meraki", "ruckus", "aruba", "cambium"), "access_point"),
]
PORT_HINTS = [
    ({9100, 515, 631}, "printer", "printer service ports open (JetDirect/LPD/IPP)"),
    ({3389}, "desktop", "RDP port open"),
    ({445, 139}, None, None),
]


def classify(h: HostResult, gateway: str | None) -> None:
    if "local" in h.sources:
        h.device_type, h.type_reason = "server", "NexTrace monitoring host (local interface address)"
        return
    if gateway and h.ip == gateway:
        h.device_type, h.type_reason = "router", "default gateway of the monitoring host"
        return
    if h.snmp:
        t, reason = snmp.classify_from_sys(h.snmp.get("descr"), h.snmp.get("services"))
        if t:
            h.device_type, h.type_reason = t, reason
            return
    v = (h.vendor or "").lower()
    for needles, t in VENDOR_TYPES:
        if any(n in v for n in needles):
            h.device_type, h.type_reason = t, f"vendor '{h.vendor}' primarily makes {t.replace('_', ' ')} devices"
            return
    ports = set(h.open_ports)
    if ports & {9100, 515, 631} and len(ports & {9100, 515, 631}) >= 2 or 9100 in ports:
        h.device_type, h.type_reason = "printer", "printer service ports open (JetDirect/LPD/IPP)"
        return
    # Everything else stays unknown: we do not guess from weak signals.
    h.device_type, h.type_reason = "unknown", None


# --------------------------------------------------------------------------- probes
async def _ping_one(ip: str, limiter: RateLimiter, sem: asyncio.Semaphore, h: dict[str, HostResult]) -> None:
    async with sem:
        await limiter.wait()
        r = await diagnostics.ping(ip, count=1, timeout_s=1.0, interval_s=0.2)
        if r["received"]:
            hr = h.setdefault(ip, HostResult(ip))
            hr.sources.add("icmp")
            if hr.response_ms is None:
                hr.response_ms = r["avg_ms"]
            if r.get("ttl"):
                hr.ttl = r["ttl"]


async def _tcp_one(ip: str, ports: list[int], limiter: RateLimiter, sem: asyncio.Semaphore, h: dict[str, HostResult]) -> None:
    async with sem:
        for port in ports:
            await limiter.wait()
            started = time.perf_counter()
            try:
                _, w = await asyncio.wait_for(asyncio.open_connection(ip, port), 1.0)
                w.close()
                hr = h.setdefault(ip, HostResult(ip))
                hr.sources.add("tcp")
                if port not in hr.open_ports:
                    hr.open_ports.append(port)
                if hr.response_ms is None:
                    hr.response_ms = round((time.perf_counter() - started) * 1000, 2)
            except ConnectionRefusedError:
                # RST means a live host answered even though the port is closed
                hr = h.setdefault(ip, HostResult(ip))
                hr.sources.add("tcp")
            except (asyncio.TimeoutError, OSError):
                pass


async def _nmap(cidr: str, rate: int) -> dict[str, dict]:
    if not which("nmap"):
        return {}
    r = await run_cmd(["nmap", "-sn", "-n", "-oX", "-", "--max-rate", str(rate), cidr], timeout=600)
    out: dict[str, dict] = {}
    if r.returncode != 0 or not r.stdout.strip().startswith("<?xml"):
        return out
    try:
        root = ET.fromstring(r.stdout)
    except ET.ParseError:
        return out
    for host in root.findall("host"):
        st = host.find("status")
        if st is None or st.get("state") != "up" or st.get("reason") == "localhost-response":
            continue
        rec: dict = {"reason": st.get("reason")}
        for a in host.findall("address"):
            if a.get("addrtype") in ("ipv4", "ipv6"):
                rec["ip"] = a.get("addr")
            elif a.get("addrtype") == "mac":
                rec["mac"] = a.get("addr")
                rec["vendor"] = a.get("vendor")
        t = host.find("times")
        if t is not None and t.get("srtt"):
            rec["rtt_ms"] = round(int(t.get("srtt")) / 1000, 3)
        if "ip" in rec:
            out[rec["ip"]] = rec
    return out


async def mdns_reverse(ip: str, timeout: float = 1.5) -> str | None:
    try:
        q = dns.message.make_query(dns.reversename.from_address(ip), dns.rdatatype.PTR)
        q.flags = 0
        # QU bit (unicast response requested)
        q.question[0].rdclass = 0x8001  # type: ignore[assignment]
        resp = await asyncio.to_thread(dns.query.udp, q, "224.0.0.251", timeout=timeout, port=5353, ignore_unexpected=True)
        for rr in resp.answer:
            for rd in rr:
                return rd.to_text().rstrip(".")
    except Exception:  # noqa: BLE001 - mDNS is best-effort
        return None
    return None


def parse_dhcp_leases() -> dict[str, dict]:
    """Parse dnsmasq and ISC dhcpd lease files listed in NEXTRACE_DHCP_LEASE_FILES."""
    leases: dict[str, dict] = {}
    files = [f.strip() for f in get_settings().dhcp_lease_files.split(",") if f.strip()]
    for f in files:
        try:
            txt = Path(f).read_text(errors="ignore")
        except OSError:
            continue
        if "lease " in txt and "{" in txt:
            for m in re.finditer(r"lease\s+(\S+)\s*\{(.*?)\}", txt, re.S):
                ip, body = m.group(1), m.group(2)
                mac = re.search(r"hardware ethernet\s+([0-9a-fA-F:]+);", body)
                host = re.search(r'client-hostname\s+"([^"]+)";', body)
                state = re.search(r"binding state\s+(\w+);", body)
                if state and state.group(1) != "active":
                    continue
                leases[ip] = {"mac": normalize_mac(mac.group(1)) if mac else None, "hostname": host.group(1) if host else None, "file": f}
        else:
            for line in txt.splitlines():
                p = line.split()
                if len(p) >= 4 and p[2].count(".") == 3:
                    leases[p[2]] = {"mac": normalize_mac(p[1]), "hostname": None if p[3] == "*" else p[3], "file": f}
    return leases




# --------------------------------------------------------------------------- scan runner
LOG_LIMIT = 300
DEEP_PROBE_WINDOW = timedelta(days=7)  # incremental scans re-probe addresses seen within this window


class ScanRunner:
    def __init__(self, scan_id: int, session_factory):
        self.scan_id = scan_id
        self.sf = session_factory
        self.hosts: dict[str, HostResult] = {}
        self.warnings: list[str] = []
        self.log: list[dict] = []
        self._cancel = False
        self._last_progress = 0.0
        self.gateway: str | None = None
        self.local_ips: set[str] = set()
        self.lan: dict = {}
        # addresses whose silence this scan can vouch for (None = the whole range)
        self.probed: set[str] | None = None
        self.mode = "full"
        self.known_recent: set[str] = set()

    # ---- bookkeeping
    def _log(self, msg: str, level: str = "info") -> None:
        self.log.append({"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"), "level": level, "msg": msg[:500]})
        del self.log[:-LOG_LIMIT]
        getattr(log, "warning" if level == "warning" else "info")("scan %s: %s", self.scan_id, msg)

    def _warn(self, msg: str) -> None:
        if msg not in self.warnings:
            self.warnings.append(msg)
        self._log(msg, "warning")

    async def _update(self, **fields) -> None:
        async with self.sf() as db:
            await db.execute(update(DiscoveryScan).where(DiscoveryScan.id == self.scan_id).values(**fields))
            await db.commit()

    async def _check_cancel(self) -> None:
        async with self.sf() as db:
            c = (await db.execute(select(DiscoveryScan.cancel_requested).where(DiscoveryScan.id == self.scan_id))).scalar()
        if c:
            self._cancel = True
            raise ScanCancelled()

    async def _progress(self, phase: str, done: int, total: int, base: float, span: float, force: bool = False) -> None:
        now = time.monotonic()
        if not force and now - self._last_progress < 1.5:
            return
        self._last_progress = now
        await self._update(phase=phase, scanned_hosts=done, progress=round(base + span * (done / max(total, 1)), 1),
                           found_hosts=len(self.hosts), log=self.log)
        await self._check_cancel()

    # ---- main
    async def run(self) -> None:
        async with self.sf() as db:
            scan = await db.get(DiscoveryScan, self.scan_id)
            if scan is None or scan.status not in ("queued",):
                return
            cfg = await get_section(db, "discovery")
            scan.status = "running"
            scan.started_at = datetime.now(timezone.utc)
            self.log = list(scan.log or [])
            await db.commit()
            methods = set(scan.methods)
            cidr = scan.targets
            subnet_id = scan.subnet_id
            self.mode = scan.mode or "full"
            attempt = scan.attempt or 1
            cred_ids = cfg.get("snmp_credential_ids") or []
            creds = []
            if "snmp" in methods and cred_ids:
                creds = (await db.execute(select(SNMPCredential).where(SNMPCredential.id.in_(cred_ids)))).scalars().all()
                for c in creds:
                    db.expunge(c)
            if self.mode == "incremental":
                net = ipaddress.ip_network(cidr, strict=False)
                since = datetime.now(timezone.utc) - DEEP_PROBE_WINDOW
                rows = (await db.execute(select(IPAddress.ip).where(IPAddress.last_seen >= since))).scalars().all()
                self.known_recent = {ip for ip in rows if _in(ip, net)}
        self._log(f"{self.mode} scan of {cidr} started (attempt {attempt}); methods: {', '.join(sorted(methods))}")
        timeout = float(cfg.get("scan_timeout_s") or 900)
        partial = False
        try:
            try:
                await asyncio.wait_for(self._probe(cidr, methods, cfg, creds), timeout)
            except asyncio.TimeoutError:
                self._cancel = True  # stops the ARP thread
                partial = True
                self.probed = set()  # a cut-short scan cannot vouch for anyone's absence
                self._warn(f"Scan timed out after {timeout:.0f}s (Settings > Discovery > scan timeout). Partial results were saved; "
                           "no device was marked offline because of this scan.")
            await self._update(phase="saving results", progress=95, log=self.log)
            async with self.sf() as db:
                summary = await merge_results(db, self.scan_id, subnet_id, cidr, self.hosts, cfg, methods,
                                              probed=self.probed, log=self._log)
                from .sysinfo import _os_release

                osr = _os_release()
                await fingerprint.gather_and_apply(
                    db, list(self.hosts),
                    {ip: {"ttl": h.ttl, "snmp": h.snmp, "open_ports": h.open_ports, "hostname": h.hostname} for ip, h in self.hosts.items()},
                    gateway=self.gateway, local_ips=self.local_ips, docker_available=get_settings().docker_enabled,
                    local_os={"name": osr.get("NAME"), "version": osr.get("VERSION_ID")} if osr else None,
                )
                scan = await db.get(DiscoveryScan, self.scan_id)
                scan.status = "partial" if partial else "completed"
                scan.progress = 100
                scan.phase = "completed (partial)" if partial else "completed"
                scan.found_hosts = len(self.hosts)
                scan.finished_at = datetime.now(timezone.utc)
                scan.warnings = self.warnings or None
                scan.summary = summary
                scan.interface = self.lan.get("interface")
                self._log(f"finished: {len(self.hosts)} responding, {summary['new']} new, {summary['ip_changes']} IP changes, "
                          f"{summary['conflicts']} conflicts, {summary['marked_offline']} marked offline")
                scan.log = self.log
                if subnet_id:
                    sn = await db.get(Subnet, subnet_id)
                    if sn:
                        sn.last_scan_at = scan.finished_at
                await emit_event(
                    db, "discovery_completed",
                    f"Discovery scan ({self.mode}) of {cidr} {'partially ' if partial else ''}completed: "
                    f"{len(self.hosts)} hosts responding, {summary['new']} new",
                    "info", subnet_id=subnet_id, details={"scan_id": self.scan_id, "mode": self.mode, **summary},
                )
                await db.commit()
        except ScanCancelled:
            self._log("cancelled by user")
            await self._update(status="cancelled", phase="cancelled", finished_at=datetime.now(timezone.utc),
                               found_hosts=len(self.hosts), log=self.log)
        except Exception as e:  # noqa: BLE001
            log.exception("scan %s failed", self.scan_id)
            retries = int(cfg.get("scan_retries") or 0)
            if attempt <= retries and not self._cancel:
                self._log(f"attempt {attempt} failed ({type(e).__name__}: {e}); retrying in 15 s", "warning")
                await self._update(log=self.log, phase=f"retrying after error (attempt {attempt + 1})")
                await asyncio.sleep(15)
                await self._update(status="queued", attempt=attempt + 1, progress=0, log=self.log, error=None)
            else:
                self._log(f"failed: {type(e).__name__}: {e}", "error")
                await self._update(status="failed", error=str(e)[:1000], finished_at=datetime.now(timezone.utc), log=self.log,
                                   warnings=self.warnings or None)

    async def _probe(self, cidr: str, methods: set[str], cfg: dict, creds: list) -> None:
        net = ipaddress.ip_network(cidr, strict=False)
        targets = [str(ip) for ip in (net.hosts() if net.num_addresses > 2 else net)]
        total = len(targets)
        await self._update(total_hosts=total, phase="preparing")
        self.lan = lan = await netinfo.lan_context(cfg.get("lan_interface") or None)
        for w in lan.get("warnings", []):
            self._warn(w)
        gateway = lan.get("gateway")
        local_ip = lan.get("ip")
        ifaces = await netinfo.list_interfaces()
        lan_ifaces = [i for i in ifaces if i["type"] not in netinfo.NON_LAN_TYPES]
        local_ips = {a["address"]: i for i in ifaces for a in i["ipv4"] + i["ipv6"]}
        self._log(f"LAN interface: {lan.get('interface') or 'none'} ({lan.get('reason')}); network mode {lan.get('network_mode')}")
        if lan.get("cidr") and not _overlaps(net, lan["cidr"]):
            self._log(f"{cidr} is not the directly connected LAN ({lan['cidr']}); only routed probes (ICMP/TCP/DNS/SNMP) can reach it")
        # The monitoring host's own addresses in this range are recorded as such, not probed
        import socket as _socket
        for ip, iface in local_ips.items():
            try:
                if ipaddress.ip_address(ip) in net and iface["type"] not in netinfo.NON_LAN_TYPES:
                    hr = self.hosts.setdefault(ip, HostResult(ip))
                    hr.add_mac(iface.get("mac"))
                    hr.hostname, hr.hostname_source = _socket.gethostname(), "local"
                    hr.sources.add("local")
                    hr.response_ms = 0.0
            except ValueError:
                pass
        targets = [t for t in targets if t not in local_ips]
        rate = int(cfg["rate_per_s"])
        sem = asyncio.Semaphore(int(cfg["concurrency"]))
        limiter = RateLimiter(rate)
        arp_done = False

        # ---- ARP sweep (layer 2: finds every powered-on host behind the switch, including those that drop ping)
        if "arp" in methods:
            local = arpscan.interface_for(cidr, lan_ifaces) if lan.get("network_mode") != "bridge" else None
            if local is None:
                self._warn("ARP sweep skipped: the range is not directly connected to the monitoring host's LAN interface"
                           + (" (Docker bridge networking)" if lan.get("network_mode") == "bridge" else ""))
            elif not arpscan.can_arp_scan():
                self._warn("ARP sweep skipped: CAP_NET_RAW is not available (see Discovery > Diagnostics)")
            else:
                iface, src_ip, src_mac = local
                self._log(f"ARP sweep of {total} addresses on {iface} at {rate}/s")
                loop = asyncio.get_running_loop()
                done_box = {"n": 0}

                def prog(n: int) -> None:
                    done_box["n"] = n

                def cancelled() -> bool:
                    return self._cancel

                task = loop.run_in_executor(
                    None, lambda: arpscan.arp_scan(iface, src_mac, src_ip, targets, rate, 2.0, 2, cancelled, prog)
                )
                try:
                    while not task.done():
                        await asyncio.sleep(1)
                        await self._progress("ARP sweep", done_box["n"], total, 0, 30)
                except (ScanCancelled, asyncio.CancelledError):
                    self._cancel = True
                    await asyncio.shield(task)
                    raise
                replies = await task
                for ip, rep in replies.items():
                    hr = self.hosts.setdefault(ip, HostResult(ip))
                    for m in rep.macs:
                        hr.add_mac(m)
                    hr.sources.add("arp")
                    hr.response_ms = rep.rtt_ms
                arp_done = not self._cancel
                self._log(f"ARP sweep: {len(replies)} hosts answered")
        # ---- nmap
        if "nmap" in methods and cfg.get("nmap_enabled", True) and self.mode == "full":
            if not which("nmap"):
                self._log("nmap discovery skipped: nmap is not installed")
            else:
                await self._progress("nmap host discovery", 0, total, 30, 10, force=True)
                found = await _nmap(cidr, rate)
                for ip, rec in found.items():
                    if ip in local_ips:
                        continue
                    hr = self.hosts.setdefault(ip, HostResult(ip))
                    hr.sources.add("nmap")
                    hr.add_mac(rec.get("mac"))
                    if hr.response_ms is None:
                        hr.response_ms = rec.get("rtt_ms")
                self._log(f"nmap: {len(found)} hosts up")
        # ---- ICMP sweep (full: whole range; incremental: hosts seen recently that ARP did not already confirm)
        if "icmp" in methods:
            if self.mode == "incremental":
                pending = sorted((self.known_recent | set(self.hosts)) - {local_ip} - set(local_ips), key=_ip_key)
            else:
                pending = [t for t in targets if t != local_ip]
            self._log(f"ICMP sweep of {len(pending)} addresses")
            tasks = [asyncio.create_task(_ping_one(ip, limiter, sem, self.hosts)) for ip in pending]
            try:
                done = 0
                for fut in asyncio.as_completed(tasks):
                    await fut
                    done += 1
                    await self._progress("ICMP sweep", done, len(pending), 40, 25)
            except (ScanCancelled, asyncio.CancelledError):
                for t in tasks:
                    t.cancel()
                raise
            if not arp_done and self.mode == "incremental":
                self.probed = set(pending)
        # ---- TCP probes: on responsive hosts (service hints) and, for small full scans, on silent hosts
        if "tcp" in methods:
            ports = list(cfg["tcp_ports"])
            silent_probe_ports = [p for p in (80, 443, 22, 445) if p in ports] or ports[:4]
            jobs = []
            for ip in targets:
                if ip == local_ip:
                    continue
                if ip in self.hosts:
                    if self.mode == "incremental" and ip in self.known_recent:
                        continue  # already characterised: incremental scans only deep-probe new hosts
                    jobs.append((ip, ports))
                elif total <= 1024 and self.mode == "full":
                    jobs.append((ip, silent_probe_ports))
            tasks = [asyncio.create_task(_tcp_one(ip, p, limiter, sem, self.hosts)) for ip, p in jobs]
            try:
                done = 0
                for fut in asyncio.as_completed(tasks):
                    await fut
                    done += 1
                    await self._progress("TCP probes", done, len(tasks), 65, 15)
            except (ScanCancelled, asyncio.CancelledError):
                for t in tasks:
                    t.cancel()
                raise
        # ---- kernel neighbor table (populated by the probes above), LAN interfaces only
        neigh_all = await netinfo.neighbors()
        ignored = 0
        neigh: dict[str, dict] = {}
        for n in neigh_all:
            if not n.get("mac") or n["family"] != "ipv4":
                continue
            if not netinfo.is_lan_interface(n.get("interface"), ifaces):
                ignored += 1
                continue
            neigh[n["ip"]] = n
        if ignored:
            self._log(f"neighbor table: ignored {ignored} entries on Docker/VPN/container interfaces")
        for ip, hr in self.hosts.items():
            if not hr.macs and ip in neigh and neigh[ip].get("state") not in ("FAILED", "INCOMPLETE"):
                hr.add_mac(neigh[ip]["mac"])
                hr.sources.add("arp-cache")
        if "arp" in methods:
            added = 0
            for ip, n in neigh.items():
                if ip in self.hosts or ip in local_ips:
                    continue
                try:
                    if ipaddress.ip_address(ip) in net and n.get("state") in ("REACHABLE", "STALE", "DELAY", "PERMANENT"):
                        hr = self.hosts.setdefault(ip, HostResult(ip))
                        hr.add_mac(n["mac"])
                        hr.sources.add("arp-cache")
                        added += 1
                except ValueError:
                    pass
            if added:
                self._log(f"neighbor table: {added} additional hosts not answering active probes")
        # ---- DHCP: lease files (when mounted) and passively observed DHCP client broadcasts
        leases: dict[str, dict] = {}
        if "dhcp" in methods:
            from .dhcp_import import active_leases

            async with self.sf() as db:
                leases = await active_leases(db)  # imported from the router's DHCP client list
            if leases:
                self._log(f"DHCP: {len(leases)} imported leases still valid (hints only, not proof a host is online)")
            leases.update(parse_dhcp_leases())  # a lease file on this host is fresher than an import
        if "dhcp" in methods and not leases and not get_settings().dhcp_lease_files:
            self._log("DHCP lease files not configured and no imported leases; using passively observed DHCP broadcasts only")
        for ip, lease in leases.items():
            if ip in self.hosts:
                hr = self.hosts[ip]
                hr.dhcp = True
                hr.sources.add("dhcp")
                if lease.get("hostname") and not hr.hostname:
                    hr.hostname, hr.hostname_source = lease["hostname"], "dhcp"
                if lease.get("mac") and not hr.macs:
                    hr.add_mac(lease["mac"])
        passive = await _passive_dhcp(self.sf, [m for h in self.hosts.values() for m in h.macs])
        for hr in self.hosts.values():
            obs = next((passive[m] for m in hr.macs if m in passive), None)
            if obs:
                hr.dhcp = True
                hr.sources.add("dhcp")
                if obs.get("hostname") and not hr.hostname:
                    hr.hostname, hr.hostname_source = obs["hostname"], "dhcp"
        # ---- name resolution (incremental: only hosts without a name yet)
        found = list(self.hosts.values())
        await self._progress("Resolving names", 0, len(found), 80, 10, force=True)

        async def names(hr: HostResult) -> None:
            async with sem:
                if "dns" in methods and not hr.hostname:
                    n = await diagnostics.reverse_lookup(hr.ip, 2.0)
                    if n:
                        hr.hostname, hr.hostname_source = n, "dns"
                        hr.sources.add("dns")
                if "mdns" in methods and not hr.hostname:
                    n = await mdns_reverse(hr.ip)
                    if n:
                        hr.hostname, hr.hostname_source = n, "mdns"
                        hr.sources.add("mdns")

        await asyncio.gather(*(names(h) for h in found))
        # ---- SNMP (managed switches / routers / servers answering with the configured credentials)
        if creds:
            snmp_targets = [h for h in found if self.mode == "full" or h.ip not in self.known_recent]
            await self._progress("SNMP queries", 0, len(snmp_targets), 90, 5, force=True)

            async def snmp_q(hr: HostResult) -> None:
                async with sem:
                    for c in creds:
                        try:
                            auth = snmp.SNMPAuth.from_credential(c)
                            auth.timeout_s, auth.retries = min(auth.timeout_s, 1.5), 0
                            vals = await snmp.get(hr.ip, auth, [snmp.SYS["descr"], snmp.SYS["object_id"], snmp.SYS["name"], snmp.SYS["services"]])
                            hr.snmp = {
                                "descr": snmp._str(vals.get(snmp.SYS["descr"])),
                                "object_id": snmp._str(vals.get(snmp.SYS["object_id"])),
                                "name": snmp._str(vals.get(snmp.SYS["name"])),
                                "services": vals.get(snmp.SYS["services"]),
                                "credential_id": c.id,
                            }
                            hr.sources.add("snmp")
                            if hr.snmp["name"] and not hr.hostname:
                                hr.hostname, hr.hostname_source = hr.snmp["name"], "snmp"
                            return
                        except Exception:  # noqa: BLE001 - host simply does not speak SNMP with these creds
                            continue

            await asyncio.gather(*(snmp_q(h) for h in snmp_targets))
        # ---- vendor & classification
        for hr in found:
            if hr.macs:
                hr.vendor = oui.lookup(hr.macs[0])
            if not hr.vendor and hr.snmp:
                hr.vendor = snmp.vendor_from_oid(hr.snmp.get("object_id"))
            fp = fingerprint.fingerprint(fingerprint.FPInput(
                ip=hr.ip, mac=hr.macs[0] if hr.macs else None, vendor=hr.vendor, hostname=hr.hostname, ttl=hr.ttl,
                open_ports=set(hr.open_ports), snmp=hr.snmp, is_gateway=bool(gateway and hr.ip == gateway),
                is_local="local" in hr.sources, docker_available=get_settings().docker_enabled,
            ))
            hr.device_type, hr.type_confidence, hr.os_family = fp.device_type, fp.type_confidence, fp.os_family
            hr.type_reason = fp.type_source
        self.gateway = gateway
        self.local_ips = set(local_ips)
        # what can this scan vouch for? ARP (layer 2) or a full ICMP/nmap sweep covers the whole range
        if self.probed is None and not (arp_done or (self.mode == "full" and methods & {"icmp", "nmap"})):
            self.probed = set()
            self._log("no reliable presence method ran (ARP/ICMP/nmap): silent hosts are not counted as missed")


def _in(ip: str, net) -> bool:
    try:
        return ipaddress.ip_address(ip) in net
    except ValueError:
        return False


def _overlaps(net, cidr: str) -> bool:
    try:
        other = ipaddress.ip_network(cidr, strict=False)
        return net.version == other.version and net.overlaps(other)
    except ValueError:
        return False


def _ip_key(ip: str):
    try:
        return (0, int(ipaddress.ip_address(ip)))
    except ValueError:
        return (1, 0)


async def _passive_dhcp(sf, macs: list[str]) -> dict[str, dict]:
    if not macs:
        return {}
    async with sf() as db:
        rows = (await db.execute(select(PassiveObservation).where(PassiveObservation.kind == "dhcp",
                                                                  PassiveObservation.mac.in_(macs)))).scalars().all()
    return {r.mac: {"hostname": r.hostname, "ip": r.ip, "details": r.details} for r in rows}


# --------------------------------------------------------------------------- merge into inventory
async def merge_results(
    db: AsyncSession, scan_id: int, subnet_id: int | None, cidr: str, hosts: dict[str, HostResult], cfg: dict, methods: set[str],
    probed: set[str] | None = None, log=None,
) -> dict:
    """Merge one scan into IPAM, IP history, conflicts and the device inventory.

    ``probed`` lists the addresses whose silence this scan can vouch for (``None`` = every address in ``cidr``),
    so incremental or interrupted scans never mark unrelated hosts offline.
    """
    say = log or (lambda msg, level="info": None)
    now = datetime.now(timezone.utc)
    net = ipaddress.ip_network(cidr, strict=False)
    new_count = conflicts = ip_changes = marked_offline = 0
    host_ips = list(hosts)
    existing = {r.ip: r for r in (await db.execute(select(IPAddress).where(IPAddress.ip.in_(host_ips or [""])))).scalars()}
    # usable MAC per answering IP, and every IP each MAC answered for in this scan
    mac_of: dict[str, str | None] = {}
    mac_ips: dict[str, list[str]] = {}
    for ip, h in hosts.items():
        m = next((identity.usable_mac(x) for x in h.macs if identity.usable_mac(x)), None)
        mac_of[ip] = m
        if m:
            mac_ips.setdefault(m, []).append(ip)
    proxy_macs = {m for m, ips in mac_ips.items() if len(ips) > 4}
    for m in proxy_macs:
        say(f"MAC {m} answered for {len(mac_ips[m])} addresses (proxy ARP or a router with many addresses); "
            "they are linked to one device and not treated as separate devices", "warning")
    macs = list(mac_ips)
    all_devices = (await db.execute(select(Device).where(or_(Device.ip.in_(host_ips or [""]), Device.mac.in_(macs or [""]))))).scalars().all()
    devices_by_ip: dict[str, Device] = {}
    devices_by_mac: dict[str, Device] = {}
    for d in all_devices:
        if d.ip and (d.ip not in devices_by_ip or (d.mac and not devices_by_ip[d.ip].mac)):
            devices_by_ip[d.ip] = d
        if d.mac:
            devices_by_mac.setdefault(d.mac, d)
    known_macs = set((await db.execute(select(IPAddress.mac).where(IPAddress.mac.in_(macs or [""])))).scalars()) | set(devices_by_mac)
    # IPAM rows that still associate an answering MAC with a *different* address
    prev_rows: dict[str, list[IPAddress]] = {}
    for r in (await db.execute(select(IPAddress).where(IPAddress.mac.in_(macs or [""]), IPAddress.ip.notin_(host_ips or [""])))).scalars():
        prev_rows.setdefault(r.mac, []).append(r)
    subnets = (await db.execute(select(Subnet))).scalars().all()
    new_hours = float(cfg.get("new_device_hours") or 24)
    sync = bool(cfg.get("inventory_sync", True))

    def subnet_for(ip: str) -> int | None:
        if subnet_id:
            return subnet_id
        a = ipaddress.ip_address(ip)
        best = None
        for s in subnets:
            n = ipaddress.ip_network(s.cidr)
            if a in n and (best is None or n.prefixlen > best[1]):
                best = (s.id, n.prefixlen)
        return best[0] if best else None

    for ip in sorted(hosts, key=_ip_key):
        h = hosts[ip]
        mac = mac_of[ip]
        minfo = identity.describe_mac(mac)
        # --- conflicts: more than one MAC answering ARP for the same IP in one scan
        if len(h.macs) > 1 and "arp" in h.sources:
            conflicts += 1
            await record_conflict(db, ip, h.macs, "confirmed",
                                  {"method": "active ARP sweep", "scan_id": scan_id, "macs": h.macs})
        rec = existing.get(ip)
        is_new_ip = rec is None
        if rec is None:
            rec = IPAddress(ip=ip, subnet_id=subnet_for(ip), first_seen=now, status="online", device_type=h.device_type)
            db.add(rec)
            existing[ip] = rec
            db.add(IPHistory(ip=ip, change="first_seen", new_value=mac or "no MAC", mac=mac, source="discovery",
                             details={"sources": sorted(h.sources), "hostname": h.hostname, "vendor": h.vendor}))
        # --- the same MAC used to hold another address: the host moved (DHCP renumbering, static change)
        moved_from: str | None = None
        if mac and mac not in proxy_macs:
            for old in prev_rows.pop(mac, []):
                if old.ip in mac_ips.get(mac, []):
                    continue  # still answering there too (multi-homed host)
                moved_from = moved_from or old.ip
                ip_changes += 1
                db.add(IPHistory(ip=ip, change="ip_changed", old_value=old.ip, new_value=ip, mac=mac, source="discovery",
                                 device_id=old.device_id, details={"from": old.ip, "to": ip, "hostname": h.hostname or old.hostname}))
                db.add(IPHistory(ip=old.ip, change="ip_released", old_value=mac, new_value=f"moved to {ip}", mac=mac,
                                 source="discovery", device_id=old.device_id))
                if old.status == "online":
                    db.add(IPHistory(ip=old.ip, change="status", old_value="online", new_value="offline", mac=mac, source="discovery",
                                     details={"reason": f"{mac} moved to {ip}"}))
                    old.status = "offline"
                old.mac = None  # the association is preserved in IP history, not as a stale current value
                old.device_id = None
                await emit_event(db, "ip_changed", f"{h.hostname or old.hostname or mac} moved from {old.ip} to {ip} (MAC {mac})", "info",
                                 subnet_id=rec.subnet_id, details={"old_ip": old.ip, "new_ip": ip, "mac": mac, "scan_id": scan_id})
                if not rec.hostname and old.hostname:
                    rec.hostname = old.hostname
                if rec.assignment == "unknown" and old.assignment != "unknown":
                    rec.assignment, rec.assignment_source = old.assignment, old.assignment_source
        if mac and rec.mac and rec.mac != mac:
            reassigned_to = next((x for x in mac_ips.get(rec.mac, []) if x != ip), None)
            if reassigned_to:
                # the previous holder is alive elsewhere: an ordinary reassignment, not spoofing
                db.add(IPHistory(ip=ip, change="reassigned", old_value=rec.mac, new_value=mac, mac=mac, source="discovery",
                                 details={"previous_holder_now_at": reassigned_to}))
                await emit_event(db, "ip_reassigned", f"{ip} reassigned from {rec.mac} (now at {reassigned_to}) to {mac}", "info",
                                 subnet_id=rec.subnet_id, details={"old": rec.mac, "new": mac, "old_now_at": reassigned_to})
            else:
                db.add(IPHistory(ip=ip, change="mac_change", old_value=rec.mac, new_value=mac, mac=mac, source="discovery"))
                await emit_event(db, "mac_changed", f"{ip} now answers from MAC {mac} (was {rec.mac})", "warning",
                                 subnet_id=rec.subnet_id, details={"old": rec.mac, "new": mac})
                if not rec.excluded:
                    await raise_alert(db, "mac_changed", f"mac_changed:{ip}:{mac}", f"MAC address changed for {ip}",
                                      f"{ip} now answers from {mac} ({oui.lookup(mac) or 'unknown vendor'}); it was {rec.mac} "
                                      f"({oui.lookup(rec.mac) or 'unknown vendor'}). This can be a replaced NIC, a different device "
                                      f"taking the address, or ARP spoofing.", device_id=rec.device_id, details={"old": rec.mac, "new": mac})
                # flip-flop between MACs within 24h => suspected conflict
                flip = (
                    await db.execute(
                        select(IPHistory).where(IPHistory.ip == ip, IPHistory.change == "mac_change",
                                                IPHistory.new_value == rec.mac, IPHistory.old_value == mac,
                                                IPHistory.ts > now - timedelta(hours=24))
                    )
                ).first()
                if flip:
                    conflicts += 1
                    await record_conflict(db, ip, [rec.mac, mac], "suspected",
                                          {"method": "MAC flapping between discovery scans", "scan_id": scan_id})
        if mac and not rec.mac and not is_new_ip and not moved_from:
            db.add(IPHistory(ip=ip, change="mac_detected", old_value=None, new_value=mac, mac=mac, source="discovery"))
            await emit_event(db, "mac_detected", f"MAC {mac} detected for {ip}", "info", subnet_id=rec.subnet_id)
        if h.hostname and rec.hostname != h.hostname and h.hostname_source in ("dns", "mdns", "dhcp", "snmp"):
            if rec.hostname:
                db.add(IPHistory(ip=ip, change="hostname_change", old_value=rec.hostname, new_value=h.hostname, mac=mac,
                                 source=h.hostname_source))
            rec.hostname = h.hostname
        if rec.status != "online" and not is_new_ip:
            db.add(IPHistory(ip=ip, change="status", old_value=rec.status, new_value="online", mac=mac, source="discovery"))
            await resolve_alert(db, f"disappeared:{ip}", note="answered a later discovery scan")
        rec.mac = mac or rec.mac
        rec.vendor = h.vendor or rec.vendor
        if rec.device_type == "unknown" and h.device_type != "unknown":
            rec.device_type = h.device_type
        rec.last_seen = now
        rec.last_response = now
        rec.response_ms = h.response_ms
        rec.status = "online"
        rec.missed_scans = 0
        rec.discovery_sources = sorted(h.sources)
        if h.dhcp and rec.assignment != "static":
            rec.assignment, rec.assignment_source = "dhcp", "DHCP lease / DHCP broadcast"

        # --- device inventory: stable identity
        res = identity.resolve(ip, mac, devices_by_mac, devices_by_ip)
        if mac and mac in proxy_macs and res.action == "ip_changed":
            res = identity.Resolution(res.device_id, "matched", reason="proxy ARP MAC")
        if res.action == "ip_changed" and len(mac_ips.get(mac or "", [])) > 1:
            dev0 = devices_by_mac[mac]
            if dev0.ip in mac_ips[mac]:
                res = identity.Resolution(dev0.id, "matched", reason="multi-homed host; primary address unchanged")
        dev: Device | None = None
        if res.device_id:
            dev = next(d for d in all_devices if d.id == res.device_id)
        if res.action == "ip_changed" and dev is not None:
            old_ip = dev.ip
            db.add(DeviceHistory(device_id=dev.id, field="ip", old_value=old_ip, new_value=ip, actor="discovery"))
            if not moved_from and old_ip:  # IPAM had no row for the old address: record the move here
                ip_changes += 1
                db.add(IPHistory(ip=ip, change="ip_changed", old_value=old_ip, new_value=ip, mac=mac, device_id=dev.id, source="discovery",
                                 details={"from": old_ip, "to": ip, "device": dev.name}))
                await emit_event(db, "ip_changed", f"{dev.name} moved from {old_ip} to {ip}", "info", device_id=dev.id,
                                 details={"old_ip": old_ip, "new_ip": ip, "mac": mac})
            if old_ip:
                devices_by_ip.pop(old_ip, None)
            dev.ip = ip
            devices_by_ip[ip] = dev
            if dev.name == old_ip:
                dev.name = h.hostname or ip
            if old_ip:
                await raise_alert(db, "ip_changed", f"ip_changed:{dev.id}:{ip}", f"{dev.name} changed IP address",
                                  f"{dev.name} ({mac}) moved from {old_ip} to {ip}. Its history was kept; no duplicate device was created.",
                                  device_id=dev.id, details={"old_ip": old_ip, "new_ip": ip, "mac": mac})
            say(f"{dev.name}: IP changed {old_ip or '(none)'} -> {ip} (MAC {mac})")
        if res.displaced_device_id and res.displaced_device_id != res.device_id:
            other = next((d for d in all_devices if d.id == res.displaced_device_id), None)
            if other is not None and other.ip == ip:
                if other.origin == "discovery" and not other.mac and dev is not None:
                    # an IP-only (temporary) identity at this address is superseded by the MAC identity
                    db.add(DeviceHistory(device_id=dev.id, field="merged", old_value=f"#{other.id} {other.name}",
                                         new_value=f"temporary IP identity at {ip} absorbed", actor="discovery"))
                    await db.execute(update(IPAddress).where(IPAddress.device_id == other.id).values(device_id=dev.id))
                    await db.execute(update(IPHistory).where(IPHistory.device_id == other.id).values(device_id=dev.id))
                    all_devices.remove(other)
                    await db.delete(other)
                    say(f"{ip}: temporary IP-only record merged into {dev.name} (MAC {mac})")
                elif other.origin != "manual" and other.identity_source != "manual":
                    db.add(DeviceHistory(device_id=other.id, field="ip", old_value=ip, new_value=None, actor="discovery"))
                    other.ip = None
                    if other.discovery_tracked and not other.inventory_only and not other.monitor_enabled:
                        other.status, other.status_changed_at = "offline", now
                    say(f"{ip} is now used by {mac}; previous holder {other.name} ({other.mac}) released it")
                else:
                    say(f"{ip} answers from {mac} but is registered to manually managed device {other.name}; left unchanged", "warning")
                if devices_by_ip.get(ip) is other:
                    devices_by_ip.pop(ip, None)
        if res.action == "mac_learned" and dev is not None and mac:
            db.add(DeviceHistory(device_id=dev.id, field="mac", old_value=None, new_value=mac, actor="discovery"))
            dev.mac, dev.identity_source, dev.mac_randomized = mac, "mac", minfo.randomized
            devices_by_mac[mac] = dev
        elif res.action == "matched" and dev is not None and mac and dev.mac and dev.mac != mac and mac not in proxy_macs:
            db.add(DeviceHistory(device_id=dev.id, field="mac", old_value=dev.mac, new_value=mac, actor="discovery"))
            dev.mac, dev.mac_randomized = mac, minfo.randomized
            devices_by_mac[mac] = dev
        if dev is None and res.action in ("new", "reassigned") and not rec.excluded:
            mac_known = bool(mac and mac in known_macs)
            if not mac_known:
                new_count += 1
                label = h.hostname or ip
                caveat = (" Its MAC is locally administered (randomized), so this may be a known device that rotated its MAC."
                          if minfo.randomized else "")
                await emit_event(db, "device_discovered", f"New device discovered: {label} ({ip}{', ' + h.vendor if h.vendor else ''})",
                                 "info", subnet_id=rec.subnet_id, details={"ip": ip, "mac": mac, "vendor": h.vendor, "scan_id": scan_id,
                                                                           "randomized_mac": minfo.randomized})
                await raise_alert(db, "new_device", f"new_device:{mac or ip}", f"New device {label}",
                                  f"Discovery found a new device at {ip} (MAC {mac or 'unknown'}, vendor {h.vendor or 'unknown'}).{caveat}",
                                  details={"ip": ip, "mac": mac})
                if h.device_type == "unknown" and not h.hostname and (not h.vendor or h.vendor.startswith("Locally administered")):
                    await raise_alert(db, "unknown_device", f"unknown_device:{mac or ip}", f"Unidentified device at {ip}",
                                      f"A device at {ip} (MAC {mac or 'unknown'}) could not be identified: no hostname, vendor or type.",
                                      details={"ip": ip, "mac": mac})
            if sync or cfg.get("auto_import"):
                monitored = bool(cfg.get("auto_import"))
                dev = Device(
                    name=h.hostname or ip, ip=ip, mac=mac, vendor=h.vendor, device_type=h.device_type, subnet_id=rec.subnet_id,
                    first_seen=now, last_seen=now, origin="discovery", identity_source="mac" if mac else "ip",
                    mac_randomized=minfo.randomized, monitor_enabled=monitored, discovery_tracked=not monitored,
                    status="unknown" if monitored else "online", status_changed_at=now, hostname=h.hostname,
                    os_family=h.os_family, management_mode="managed",
                    notes=minfo.note if minfo.randomized else None,
                )
                db.add(dev)
                await db.flush()
                all_devices.append(dev)
                devices_by_ip[ip] = dev
                if mac:
                    devices_by_mac[mac] = dev
                db.add(DeviceHistory(device_id=dev.id, field="created", new_value=ip,
                                     actor=f"discovery ({'mac' if mac else 'ip'} identity)"))
        if dev is not None:
            rec.device_id = dev.id
            dev.last_seen = now
            dev.last_discovered_at = now
            dev.discovery_sources = sorted(set(h.sources))
            dev.missed_discoveries = 0
            if not dev.vendor and h.vendor:
                dev.vendor = h.vendor
            if dev.subnet_id is None:
                dev.subnet_id = rec.subnet_id
            if dev.inventory_only:
                pass  # user chose inventory-only: never driven by discovery
            elif dev.discovery_tracked and not dev.monitor_enabled:
                if dev.status != "online":
                    db.add(DeviceHistory(device_id=dev.id, field="status", old_value=dev.status, new_value="online", actor="discovery"))
                    dev.status, dev.status_changed_at = "online", now
                if "icmp" in h.sources and h.response_ms is not None:
                    dev.last_latency_ms = h.response_ms
        db.add(
            DiscoveredHost(
                scan_id=scan_id, ip=ip, mac=mac or (h.macs[0] if h.macs else None), extra_macs=h.macs[1:] or None, hostname=h.hostname,
                hostname_source=h.hostname_source, vendor=h.vendor, device_type=h.device_type, type_reason=h.type_reason,
                response_ms=h.response_ms, open_ports=sorted(h.open_ports) or None,
                snmp_sysdescr=(h.snmp or {}).get("descr"), sources=sorted(h.sources), status="online",
                device_id=dev.id if dev else None, type_confidence=h.type_confidence, os_family=h.os_family, ttl=h.ttl,
                imported=dev is not None,
            )
        )

    # --- addresses this scan could vouch for that did not answer
    threshold = int(cfg["mark_offline_after_scans"])
    grace = timedelta(minutes=float(cfg.get("offline_after_minutes") or 0))

    def vouched(ip: str | None) -> bool:
        if not ip or ip in hosts or not _in(ip, net):
            return False
        return probed is None or ip in probed

    if probed is None or probed:
        missing = (await db.execute(select(IPAddress).where(IPAddress.ip.notin_(host_ips or [""])))).scalars().all()
        for rec in missing:
            if not vouched(rec.ip):
                continue
            rec.missed_scans = (rec.missed_scans or 0) + 1
            stale = rec.last_seen is None or now - rec.last_seen >= grace
            if rec.status == "online" and rec.missed_scans >= threshold and stale:
                db.add(IPHistory(ip=rec.ip, change="status", old_value="online", new_value="offline", mac=rec.mac, source="discovery",
                                 device_id=rec.device_id, details={"missed_scans": rec.missed_scans}))
                rec.status = "offline"
                marked_offline += 1
                await emit_event(db, "device_disappeared", f"{rec.hostname or rec.ip} ({rec.ip}) no longer answers discovery scans",
                                 "warning", device_id=rec.device_id, subnet_id=rec.subnet_id,
                                 details={"ip": rec.ip, "mac": rec.mac, "missed_scans": rec.missed_scans})
                linked_dev = await db.get(Device, rec.device_id) if rec.device_id else None
                monitored = bool(linked_dev and linked_dev.monitor_enabled)
                inventory_only = bool(linked_dev and linked_dev.inventory_only)
                # monitored devices raise device_offline from heartbeat instead; inventory-only devices never alert
                if not rec.excluded and not monitored and not inventory_only:
                    await raise_alert(db, "device_disappeared", f"disappeared:{rec.ip}", f"Device disappeared: {rec.hostname or rec.ip}",
                                      f"{rec.ip} (MAC {rec.mac or 'unknown'}, {rec.vendor or 'unknown vendor'}) did not answer the "
                                      f"last {rec.missed_scans} discovery scans and was last seen {rec.last_seen:%Y-%m-%d %H:%M} UTC."
                                      if rec.last_seen else f"{rec.ip} did not answer the last {rec.missed_scans} discovery scans.",
                                      device_id=rec.device_id, details={"ip": rec.ip, "mac": rec.mac})
        # discovery-tracked inventory devices follow the same thresholds
        tracked = (await db.execute(select(Device).where(Device.discovery_tracked.is_(True), Device.monitor_enabled.is_(False),
                                                         Device.inventory_only.is_(False), Device.ip.is_not(None),
                                                         Device.ip.notin_(host_ips or [""])))).scalars().all()
        for d in tracked:
            if not vouched(d.ip):
                continue
            d.missed_discoveries = (d.missed_discoveries or 0) + 1
            stale = d.last_seen is None or now - d.last_seen >= grace
            if d.status != "offline" and d.missed_discoveries >= threshold and stale:
                db.add(DeviceHistory(device_id=d.id, field="status", old_value=d.status, new_value="offline", actor="discovery"))
                d.status, d.status_changed_at = "offline", now
    # resolve 'confirmed' ARP conflicts in this range that were not reproduced by an ARP sweep
    if "arp" in methods and (probed is None):
        open_conf = (await db.execute(select(IPConflict).where(IPConflict.status == "active"))).scalars().all()
        for c in open_conf:
            h = hosts.get(c.ip)
            if _in(c.ip, net) and (h is None or len(h.macs) <= 1) and c.confidence == "confirmed":
                c.status = "resolved"
                c.resolved_at = now
                await resolve_alert(db, f"duplicate_ip:{c.ip}", note="not reproduced by a later ARP sweep")
    await db.flush()
    await refresh_ip_statuses(db)
    new_recent = (await db.execute(select(func.count()).select_from(Device).where(Device.first_seen >= now - timedelta(hours=new_hours)))).scalar()
    return {"responding": len(hosts), "new": new_count, "conflicts": conflicts, "ip_changes": ip_changes,
            "marked_offline": marked_offline, "new_devices_window": new_recent,
            "vouched": "range" if probed is None else len(probed)}


async def record_conflict(db: AsyncSession, ip: str, macs: list[str], confidence: str, evidence: dict) -> None:
    now = datetime.now(timezone.utc)
    c = (await db.execute(select(IPConflict).where(IPConflict.ip == ip, IPConflict.status == "active"))).scalar_one_or_none()
    if c:
        c.last_observed = now
        c.macs = sorted(set(c.macs) | set(macs))
        if confidence == "confirmed":
            c.confidence = "confirmed"
        c.evidence = {**(c.evidence or {}), "last": evidence}
        return
    db.add(IPConflict(ip=ip, macs=sorted(set(macs)), confidence=confidence, evidence={"first": evidence}))
    db.add(IPHistory(ip=ip, change="conflict", old_value=None, new_value=", ".join(sorted(set(macs))), source="discovery",
                     details={"confidence": confidence, **{k: v for k, v in evidence.items() if k != "macs"}}))
    vendors = {m: oui.lookup(m) for m in macs}
    await emit_event(db, "ip_conflict", f"{'Duplicate' if confidence == 'confirmed' else 'Possible duplicate'} IP {ip}: "
                     f"answered by {', '.join(macs)}", "critical" if confidence == "confirmed" else "warning",
                     details={"macs": macs, "vendors": vendors, **evidence})
    await raise_alert(db, "duplicate_ip", f"duplicate_ip:{ip}", f"Duplicate IP {'detected' if confidence == 'confirmed' else 'suspected'}: {ip}",
                      f"{ip} is used by multiple MAC addresses: {', '.join(f'{m} ({vendors[m] or 'unknown vendor'})' for m in macs)}. "
                      f"Evidence: {evidence.get('method')}.",
                      severity="critical" if confidence == "confirmed" else "warning", details={"macs": macs})


async def refresh_ip_statuses(db: AsyncSession) -> None:
    """Reserved addresses that are not answering are shown as 'reserved'."""
    await db.execute(
        update(IPAddress).where(IPAddress.reserved.is_(True), IPAddress.status.in_(["offline", "unknown", "available"]))
        .values(status="reserved")
    )
    await db.execute(
        update(IPAddress).where(IPAddress.reserved.is_(False), IPAddress.status == "reserved")
        .values(status="unknown")
    )


class ScanBusy(Exception):
    """Another scan of an overlapping range is already queued or running."""

    def __init__(self, scan: DiscoveryScan):
        super().__init__(f"scan #{scan.id} of {scan.targets} is already {scan.status}")
        self.scan = scan


async def find_active(db: AsyncSession, cidr: str) -> DiscoveryScan | None:
    net = ipaddress.ip_network(cidr, strict=False)
    for s in (await db.execute(select(DiscoveryScan).where(DiscoveryScan.status.in_(["queued", "running"])))).scalars():
        if _overlaps(net, s.targets):
            return s
    return None


async def create_scan(db: AsyncSession, cidr: str, methods: list[str], subnet_id: int | None, user: str | None,
                      mode: str = "full") -> DiscoveryScan:
    """Queue a scan, or return the queued/running scan that already covers an overlapping range (duplicate prevention)."""
    net = ipaddress.ip_network(cidr, strict=False)
    busy = await find_active(db, str(net))
    if busy is not None:
        return busy
    scan = DiscoveryScan(targets=str(net), methods=methods, subnet_id=subnet_id, triggered_by=user, status="queued", mode=mode,
                         log=[{"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"), "level": "info",
                               "msg": f"{mode} scan queued by {user or 'system'}"}])
    db.add(scan)
    await db.flush()
    return scan


async def plan_auto_scan(db: AsyncSession, cfg: dict, lan: dict, now: datetime | None = None) -> tuple[str, Subnet] | None:
    """Decide whether the LAN subnet needs an automatic scan now: returns (mode, subnet) or None.

    The LAN subnet is the monitoring host's real LAN (never a Docker bridge). It is added to IPAM once if missing.
    A full rediscovery runs every ``full_scan_interval_hours``; incremental scans run every ``auto_scan_interval_minutes``.
    """
    now = now or datetime.now(timezone.utc)
    if not cfg.get("auto_scan_enabled") or not lan.get("cidr") or lan.get("network_mode") == "bridge":
        return None
    cidr = str(ipaddress.ip_network(lan["cidr"], strict=False))
    try:
        validate_scan_range(cidr, cfg["allow_public"], cfg["max_hosts"])
    except Exception:  # noqa: BLE001 - TargetError: too large or not private; the scheduler skips it
        return None
    sn = (await db.execute(select(Subnet).where(Subnet.cidr == cidr))).scalar_one_or_none()
    if sn is None:
        sn = Subnet(name=f"LAN {lan.get('interface')} ({cidr})", cidr=cidr, interface=lan.get("interface"),
                    gateway=lan.get("gateway") if lan.get("gateway_on_lan") else None, auto_detected=True,
                    description=f"Physical LAN of the monitoring host ({lan.get('interface')}, {lan.get('ip')}); added by automatic discovery")
        db.add(sn)
        await db.flush()
    if not sn.discovery_enabled or sn.scan_interval_minutes:
        return None  # disabled, or scheduled by its own per-subnet interval
    last_full = (await db.execute(select(func.max(DiscoveryScan.finished_at)).where(
        DiscoveryScan.targets == cidr, DiscoveryScan.mode == "full", DiscoveryScan.status.in_(["completed", "partial"])))).scalar()
    last_any = (await db.execute(select(func.max(DiscoveryScan.created_at)).where(DiscoveryScan.targets == cidr))).scalar()
    if last_full is None or now - last_full >= timedelta(hours=float(cfg.get("full_scan_interval_hours") or 6)):
        if last_any is None or now - last_any >= timedelta(minutes=2):
            return "full", sn
        return None
    if last_any is None or now - last_any >= timedelta(minutes=float(cfg.get("auto_scan_interval_minutes") or 15)):
        return "incremental", sn
    return None
