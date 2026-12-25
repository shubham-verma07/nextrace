"""TCP port & service scanner.

* TCP connect scan (no raw packets, no exploitation, no brute force): a completed
  handshake is ``open``, a RST is ``closed`` and no answer within the timeout is ``filtered``.
* Bounded concurrency, a global packet rate limit and per-connection timeouts.
* Service detection on open ports only: protocol greeting banners (SSH, FTP, SMTP, POP3,
  IMAP, MySQL, VNC...), one HTTP ``HEAD``/``GET /`` request, and a TLS handshake that reads
  the certificate. When nmap is installed, ``nmap -sT -sV --version-light`` refines product
  and version for the open ports. Service names from the IANA port table are marked as a guess.
* Optional nmap OS detection (needs CAP_NET_RAW on the nmap binary; off by default).
* Scope: targets must be inside a configured IPAM subnet (or any private address when
  explicitly allowed); public addresses need an explicit admin setting.
* Results are compared with the stored service state to record port changes and raise
  new-port / closed-port / unexpected-service alerts.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
import ssl
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import get_settings
from ..models import Device, IPAddress, PortChange, PortResult, PortScan, ServiceRecord, Subnet
from .alerting import emit_event, raise_alert, resolve_alert, rule_threshold
from .proc import run_cmd, which
from .settings_store import get_section

log = logging.getLogger("nextrace.portscan")

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 3306, 3389, 5432, 5900, 8080, 8443, 9200, 27017]
EXTENDED_PORTS = sorted(set(COMMON_PORTS + [
    20, 69, 88, 102, 111, 113, 119, 123, 137, 161, 179, 389, 427, 465, 502, 514, 515, 548, 554, 587, 631, 636, 873, 902,
    993, 995, 1080, 1194, 1433, 1521, 1723, 1883, 1900, 2049, 2082, 2083, 2181, 2375, 2376, 2379, 3000, 3128, 3268, 3478,
    4369, 4443, 4789, 5000, 5001, 5060, 5061, 5353, 5601, 5672, 5683, 5985, 5986, 6000, 6379, 6443, 6667, 7000, 7001, 7547,
    7777, 8000, 8006, 8008, 8009, 8081, 8086, 8088, 8123, 8181, 8200, 8291, 8333, 8500, 8728, 8729, 8883, 8888, 9000, 9001,
    9090, 9091, 9100, 9300, 9418, 9443, 9999, 10000, 10050, 10051, 11211, 15672, 25565, 32400, 49152, 50000, 62078,
]))
PROFILES = {"common": COMMON_PORTS, "extended": EXTENDED_PORTS}

PORT_NAMES = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 69: "tftp", 80: "http", 88: "kerberos",
    102: "s7comm", 110: "pop3", 111: "rpcbind", 119: "nntp", 123: "ntp", 135: "msrpc", 137: "netbios-ns", 139: "netbios-ssn",
    143: "imap", 161: "snmp", 179: "bgp", 389: "ldap", 427: "svrloc", 443: "https", 445: "microsoft-ds", 465: "smtps",
    502: "modbus", 514: "shell", 515: "printer", 548: "afp", 554: "rtsp", 587: "submission", 631: "ipp", 636: "ldaps",
    873: "rsync", 902: "vmware-auth", 993: "imaps", 995: "pop3s", 1080: "socks", 1194: "openvpn", 1433: "ms-sql",
    1521: "oracle", 1723: "pptp", 1883: "mqtt", 1900: "upnp", 2049: "nfs", 2181: "zookeeper", 2375: "docker",
    2376: "docker-tls", 2379: "etcd", 3000: "http-alt", 3128: "squid-http", 3268: "globalcatldap", 3306: "mysql",
    3389: "ms-wbt-server", 3478: "stun", 4369: "epmd", 5000: "upnp/http", 5001: "http-alt", 5060: "sip", 5061: "sips",
    5353: "mdns", 5432: "postgresql", 5601: "kibana", 5672: "amqp", 5900: "vnc", 5985: "winrm", 5986: "winrm-https",
    6379: "redis", 6443: "kubernetes-api", 6667: "irc", 7547: "cwmp", 8000: "http-alt", 8006: "proxmox", 8008: "http",
    8080: "http-proxy", 8081: "http-alt", 8086: "influxdb", 8088: "http-alt", 8123: "home-assistant", 8291: "winbox",
    8443: "https-alt", 8728: "routeros-api", 8883: "mqtt-tls", 8888: "http-alt", 9000: "http-alt", 9090: "http-alt",
    9100: "jetdirect", 9200: "elasticsearch", 9300: "elasticsearch-transport", 9418: "git", 9443: "https-alt",
    10000: "webmin", 10050: "zabbix-agent", 10051: "zabbix-server", 11211: "memcached", 15672: "rabbitmq-mgmt",
    25565: "minecraft", 27017: "mongodb", 32400: "plex", 62078: "iphone-sync",
}
HTTP_PORTS = {80, 81, 591, 3000, 5000, 5001, 7001, 8000, 8006, 8008, 8080, 8081, 8086, 8088, 8123, 8181, 8200, 8443, 8500,
              8888, 9000, 9090, 9091, 9200, 9443, 10000, 15672, 32400, 443, 4443, 5601, 6443}
TLS_PORTS = {443, 465, 636, 993, 995, 2376, 4443, 5061, 5986, 6443, 8006, 8443, 8883, 9443}
GREETING_PORTS = {21, 22, 23, 25, 110, 143, 587, 3306, 5900, 6667, 11211, 2181}
RISKY_SERVICES = {21: "FTP (cleartext)", 23: "Telnet (cleartext)", 445: "SMB", 139: "NetBIOS", 3389: "RDP", 5900: "VNC",
                  2375: "Docker API (unauthenticated)", 6379: "Redis", 9200: "Elasticsearch", 27017: "MongoDB",
                  11211: "Memcached", 1433: "MS SQL", 3306: "MySQL", 5432: "PostgreSQL", 161: "SNMP", 69: "TFTP"}


class ScopeError(Exception):
    pass


def parse_ports(spec: str, max_ports: int) -> list[int]:
    """'22,80,8000-8100' -> sorted unique ports; raises ValueError on bad input."""
    ports: set[int] = set()
    spec = (spec or "").replace(" ", "")
    if not spec or not re.fullmatch(r"[0-9,\-]+", spec):
        raise ValueError("Ports must be numbers and ranges such as 22,80,8000-8100")
    for part in spec.split(","):
        if not part:
            continue
        if "-" in part:
            a, _, b = part.partition("-")
            if not a or not b:
                raise ValueError(f"Invalid range '{part}'")
            lo, hi = int(a), int(b)
            if not (1 <= lo <= hi <= 65535):
                raise ValueError(f"Invalid range '{part}'")
            if hi - lo + 1 + len(ports) > max_ports:
                raise ValueError(f"At most {max_ports} ports per scan (Settings > Port scanning)")
            ports.update(range(lo, hi + 1))
        else:
            p = int(part)
            if not 1 <= p <= 65535:
                raise ValueError(f"Invalid port {p}")
            ports.add(p)
        if len(ports) > max_ports:
            raise ValueError(f"At most {max_ports} ports per scan (Settings > Port scanning)")
    return sorted(ports)


def ports_for(profile: str, custom: str | None, max_ports: int) -> tuple[list[int], str]:
    if profile in PROFILES:
        return PROFILES[profile], ",".join(map(str, PROFILES[profile]))
    if profile == "full":
        if max_ports < 65535:
            raise ValueError("The full profile (1-65535) needs 'max ports per scan' set to 65535 in Settings > Port scanning")
        return list(range(1, 65536)), "1-65535"
    if profile == "custom":
        ports = parse_ports(custom or "", max_ports)
        return ports, custom or ""
    raise ValueError("profile must be common, extended, full or custom")


async def check_scope(db: AsyncSession, ip: str, cfg: dict) -> None:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError as e:
        raise ScopeError("Invalid IP address") from e
    if a.is_multicast or a.is_unspecified or a.is_loopback and not cfg.get("allow_loopback", False):
        raise ScopeError("Multicast, unspecified and loopback addresses cannot be scanned")
    rec = (await db.execute(select(IPAddress).where(IPAddress.ip == ip))).scalar_one_or_none()
    if rec is not None and rec.excluded:
        raise ScopeError(f"{ip} is excluded from scanning (IPAM / inventory exclusion)")
    dev = (await db.execute(select(Device).where(Device.ip == ip))).scalars().first()
    if dev is not None and dev.excluded:
        raise ScopeError(f"{ip} is excluded from scanning (inventory exclusion)")
    subnets = [ipaddress.ip_network(c) for c in (await db.execute(select(Subnet.cidr))).scalars().all()]
    in_subnet = any(a in n for n in subnets)
    if not a.is_private and not a.is_link_local:
        if not cfg.get("allow_public"):
            raise ScopeError("Public addresses cannot be scanned unless an admin enables it (Settings > Port scanning)")
        if not in_subnet:
            raise ScopeError("Public targets must be inside a configured IPAM subnet")
        return
    if not in_subnet and not cfg.get("allow_unlisted_private"):
        raise ScopeError(f"{ip} is not inside a configured IPAM subnet. Add the subnet in IPAM, or allow scanning any "
                         f"private address in Settings > Port scanning.")


async def create_scan(db: AsyncSession, ip: str, profile: str, custom: str | None, service_detection: bool, user: str | None,
                      os_detection: bool = False) -> PortScan:
    cfg = await get_section(db, "portscan")
    await check_scope(db, ip, cfg)
    ports, spec = ports_for(profile, custom, int(cfg["max_ports"]))
    existing = (await db.execute(select(PortScan).where(PortScan.target == ip, PortScan.status.in_(["queued", "running"])))).scalars().first()
    if existing:
        return existing
    dev = (await db.execute(select(Device).where(Device.ip == ip))).scalars().first()
    scan = PortScan(target=ip, device_id=dev.id if dev else None, profile=profile, ports_spec=spec, total_ports=len(ports),
                    service_detection=service_detection, triggered_by=user, status="queued",
                    summary={"os_detection": bool(os_detection)})
    db.add(scan)
    await db.flush()
    return scan


# --------------------------------------------------------------------------- probes
async def probe_port(ip: str, port: int, timeout: float) -> tuple[str, float | None]:
    started = time.perf_counter()
    try:
        _, w = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
        ms = round((time.perf_counter() - started) * 1000, 2)
        w.close()
        try:
            await asyncio.wait_for(w.wait_closed(), 0.5)
        except (asyncio.TimeoutError, OSError):
            pass
        return "open", ms
    except ConnectionRefusedError:
        return "closed", round((time.perf_counter() - started) * 1000, 2)
    except (asyncio.TimeoutError, TimeoutError):
        return "filtered", None
    except OSError:
        # EHOSTUNREACH/ENETUNREACH etc.: an ICMP error means the port cannot be reached (filtered)
        return "filtered", None


def _clean(b: bytes) -> str:
    return re.sub(r"[^\x20-\x7e]+", " ", b.decode("latin-1", errors="replace")).strip()[:400]


GREETING_PARSERS: list[tuple[str, str, str]] = [
    # regex, service, product template
    (r"^SSH-[\d.]+-(\S+)", "ssh", "{0}"),
    (r"^220[ -].*?(vsFTPd [\d.]+|ProFTPD [\d.]+|Pure-FTPd|FileZilla Server [\d.]+|Microsoft FTP Service)", "ftp", "{0}"),
    (r"^220[ -].*?(Postfix|Exim [\d.]+|Microsoft ESMTP MAIL Service|Sendmail [\d.]+|ESMTP)", "smtp", "{0}"),
    (r"^220[ -]", "ftp/smtp", ""),
    (r"^\+OK.*?(Dovecot|Courier|POP3)", "pop3", "{0}"),
    (r"^\* OK.*?(Dovecot|Courier|Cyrus|IMAP4rev1)", "imap", "{0}"),
    (r"^RFB (\d{3}\.\d{3})", "vnc", "RFB {0}"),
]


def parse_greeting(port: int, raw: bytes) -> dict:
    text = _clean(raw)
    out: dict = {"banner": text or None}
    if port == 3306 and len(raw) > 5 and raw[4] in (10, 9):
        ver = raw[5:].split(b"\x00", 1)[0].decode("latin-1", errors="replace")
        out.update(service="mysql", product="MariaDB" if "mariadb" in ver.lower() else "MySQL",
                   version=re.sub(r"-MariaDB.*", "", ver)[:64])
        return out
    for pat, svc, tmpl in GREETING_PARSERS:
        m = re.search(pat, text)
        if m:
            out["service"] = svc
            prod = tmpl.format(*m.groups()) if tmpl and m.groups() else None
            if prod:
                if svc == "ssh":
                    pm = re.match(r"([A-Za-z]+)[_-]([\w.]+)", prod)
                    if pm:
                        out["product"], out["version"] = pm.group(1), pm.group(2)
                    else:
                        out["product"] = prod
                else:
                    pv = re.match(r"(.+?) ([\d.]+)$", prod)
                    out["product"], out["version"] = (pv.group(1), pv.group(2)) if pv else (prod, None)
            break
    return out


async def grab_greeting(ip: str, port: int, timeout: float) -> dict:
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
    except (OSError, asyncio.TimeoutError):
        return {}
    try:
        data = await asyncio.wait_for(r.read(512), 2.0)
        return parse_greeting(port, data) if data else {}
    except (asyncio.TimeoutError, OSError):
        return {}
    finally:
        w.close()


def _cert_info(cert: dict | None, der: bytes | None) -> dict:
    info: dict = {}
    if cert:
        def name(seq):
            return ", ".join(f"{k}={v}" for rdn in seq or () for k, v in rdn)
        info["subject"] = name(cert.get("subject"))
        info["issuer"] = name(cert.get("issuer"))
        info["not_before"] = cert.get("notBefore")
        info["not_after"] = cert.get("notAfter")
        info["san"] = [v for k, v in cert.get("subjectAltName", ()) if k in ("DNS", "IP Address")][:20]
    elif der:
        try:
            from cryptography import x509

            c = x509.load_der_x509_certificate(der)
            info["subject"] = c.subject.rfc4514_string()
            info["issuer"] = c.issuer.rfc4514_string()
            info["not_before"] = c.not_valid_before_utc.isoformat()
            info["not_after"] = c.not_valid_after_utc.isoformat()
            try:
                ext = c.extensions.get_extension_for_class(x509.SubjectAlternativeName)
                info["san"] = [str(getattr(v, "value", v)) for v in ext.value][:20]
            except x509.ExtensionNotFound:
                info["san"] = []
            info["self_signed"] = c.subject == c.issuer
        except Exception:  # noqa: BLE001
            pass
    if info.get("not_after"):
        try:
            exp = datetime.fromisoformat(info["not_after"]) if "T" in info["not_after"] else \
                datetime.strptime(info["not_after"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            info["not_after"] = exp.isoformat()
            info["days_left"] = round((exp - datetime.now(timezone.utc)).total_seconds() / 86400, 1)
        except ValueError:
            pass
    return info


async def tls_probe(ip: str, port: int, timeout: float, server_name: str | None = None) -> dict | None:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(ip, port, ssl=ctx, server_hostname=server_name), timeout + 2)
    except (OSError, asyncio.TimeoutError, ssl.SSLError):
        return None
    try:
        sslobj = w.get_extra_info("ssl_object")
        der = sslobj.getpeercert(binary_form=True) if sslobj else None
        info = _cert_info(None, der)
        info["protocol"] = sslobj.version() if sslobj else None
        info["cipher"] = sslobj.cipher()[0] if sslobj and sslobj.cipher() else None
        return info
    finally:
        w.close()


async def http_probe(ip: str, port: int, tls: bool, timeout: float) -> dict | None:
    import httpx

    url = f"{'https' if tls else 'http'}://{ip if ':' not in ip else '[' + ip + ']'}:{port}/"
    try:
        async with httpx.AsyncClient(verify=False, timeout=timeout + 2, follow_redirects=False, trust_env=False) as c:  # noqa: S501 - fingerprinting only
            resp = await c.get(url, headers={"User-Agent": "NexTrace-ServiceDetect/1.0"})
    except (httpx.HTTPError, OSError, ssl.SSLError):
        return None
    title = None
    m = re.search(rb"<title[^>]*>(.*?)</title>", resp.content[:65536], re.I | re.S)
    if m:
        title = re.sub(r"\s+", " ", m.group(1).decode("utf-8", errors="replace")).strip()[:200]
    return {"status": resp.status_code, "server": resp.headers.get("server"), "title": title,
            "powered_by": resp.headers.get("x-powered-by"), "location": resp.headers.get("location")}


async def nmap_services(ip: str, ports: list[int], timeout: float = 300) -> dict[int, dict]:
    if not ports or not which("nmap"):
        return {}
    argv = ["nmap", "-sT", "-sV", "--version-light", "-Pn", "-n", "--max-retries", "1", "-p",
            ",".join(map(str, ports[:1000])), "-oX", "-", ip]
    r = await run_cmd(argv, timeout=timeout)
    return parse_nmap_xml(r.stdout).get("ports", {}) if r.returncode == 0 else {}


async def nmap_os(ip: str, open_port: int | None, closed_port: int | None) -> tuple[dict | None, str | None]:
    if not which("nmap"):
        return None, "nmap is not installed"
    argv = ["nmap", "--privileged", "-O", "--osscan-limit", "-Pn", "-n", "--max-retries", "1"]
    pl = [str(p) for p in (open_port, closed_port) if p]
    if pl:
        argv += ["-p", ",".join(pl)]
    argv += ["-oX", "-", ip]
    r = await run_cmd(argv, timeout=180)
    if r.returncode != 0:
        err = (r.stderr or r.stdout).strip().splitlines()
        return None, ("nmap OS detection failed: " + (err[-1] if err else f"exit {r.returncode}"))[:300]
    res = parse_nmap_xml(r.stdout)
    if not res.get("os"):
        return None, "nmap could not determine the OS (needs at least one open and one closed port)"
    return res["os"], None


def parse_nmap_xml(xml: str) -> dict:
    out: dict = {"ports": {}, "os": None}
    if not xml.strip().startswith("<?xml"):
        return out
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return out
    host = root.find("host")
    if host is None:
        return out
    for p in host.findall("ports/port"):
        st = p.find("state")
        svc = p.find("service")
        port = int(p.get("portid"))
        rec = {"state": st.get("state") if st is not None else None}
        if svc is not None:
            rec.update(service=svc.get("name"), product=svc.get("product"), version=svc.get("version"),
                       extrainfo=svc.get("extrainfo"), ostype=svc.get("ostype"), method=svc.get("method"),
                       conf=int(svc.get("conf") or 0))
        out["ports"][port] = rec
    best = None
    for m in host.findall("os/osmatch"):
        acc = int(m.get("accuracy") or 0)
        if best is None or acc > best["accuracy"]:
            cls = m.find("osclass")
            best = {"name": m.get("name"), "accuracy": acc,
                    "family": cls.get("osfamily") if cls is not None else None,
                    "gen": cls.get("osgen") if cls is not None else None,
                    "type": cls.get("type") if cls is not None else None,
                    "vendor": cls.get("vendor") if cls is not None else None}
    out["os"] = best
    return out


async def detect_service(ip: str, port: int, timeout: float) -> dict:
    """Banner/HTTP/TLS based detection for one open port."""
    res: dict = {"service": PORT_NAMES.get(port), "method": "port-table" if port in PORT_NAMES else None}
    extra: dict = {}
    if port in GREETING_PORTS or port not in HTTP_PORTS | TLS_PORTS:
        g = await grab_greeting(ip, port, timeout)
        if g.get("banner"):
            extra["banner"] = g["banner"]
        if g.get("service"):
            res.update({k: v for k, v in g.items() if k in ("service", "product", "version") and v})
            res["method"] = "banner"
    tls = None
    if port in TLS_PORTS or (port not in GREETING_PORTS and res.get("method") != "banner"):
        tls = await tls_probe(ip, port, timeout)
        if tls:
            extra["tls"] = tls
            if port not in PORT_NAMES or res.get("method") == "port-table":
                res["method"] = "tls"
    if port in HTTP_PORTS or tls or (res.get("method") in (None, "port-table") and port not in GREETING_PORTS):
        h = await http_probe(ip, port, bool(tls), timeout)
        if h:
            extra["http"] = h
            res["service"] = "https" if tls else "http"
            res["method"] = "http"
            if h.get("server"):
                sv = re.match(r"([\w\-. ]+?)(?:/([\w.\-]+))?(?:\s|$)", h["server"])
                if sv:
                    res["product"] = sv.group(1).strip()[:128]
                    if sv.group(2):
                        res["version"] = sv.group(2)[:64]
    elif tls and res.get("service") in (None,):
        res["service"] = "ssl/unknown"
    res["extra"] = extra
    return res


# --------------------------------------------------------------------------- runner
class PortScanRunner:
    def __init__(self, scan_id: int, session_factory):
        self.scan_id = scan_id
        self.sf = session_factory
        self.warnings: list[str] = []

    async def _update(self, **fields) -> None:
        async with self.sf() as db:
            await db.execute(update(PortScan).where(PortScan.id == self.scan_id).values(**fields))
            await db.commit()

    async def _cancelled(self) -> bool:
        async with self.sf() as db:
            return bool((await db.execute(select(PortScan.cancel_requested).where(PortScan.id == self.scan_id))).scalar())

    async def run(self) -> None:
        async with self.sf() as db:
            scan = await db.get(PortScan, self.scan_id)
            if scan is None or scan.status != "queued":
                return
            cfg = await get_section(db, "portscan")
            try:
                await check_scope(db, scan.target, cfg)  # re-check: settings or exclusions may have changed
                ports, _ = ports_for(scan.profile, scan.ports_spec, int(cfg["max_ports"]))
            except (ScopeError, ValueError) as e:
                scan.status, scan.error, scan.finished_at = "failed", str(e), datetime.now(timezone.utc)
                await db.commit()
                return
            scan.status, scan.started_at, scan.phase = "running", datetime.now(timezone.utc), "TCP connect scan"
            ip, service_detection = scan.target, scan.service_detection
            os_detection = bool((scan.summary or {}).get("os_detection")) and cfg.get("os_detection_allowed", False)
            if (scan.summary or {}).get("os_detection") and not cfg.get("os_detection_allowed", False):
                self.warnings.append("OS detection skipped: disabled in Settings > Port scanning")
            await db.commit()
        try:
            await self._scan(ip, ports, cfg, service_detection, os_detection)
        except asyncio.CancelledError:
            await self._update(status="cancelled", phase="cancelled", finished_at=datetime.now(timezone.utc))
            raise
        except _Cancelled:
            await self._update(status="cancelled", phase="cancelled", finished_at=datetime.now(timezone.utc),
                               warnings=self.warnings or None)
        except Exception as e:  # noqa: BLE001
            log.exception("port scan %s failed", self.scan_id)
            await self._update(status="failed", error=str(e)[:1000], finished_at=datetime.now(timezone.utc))

    async def _scan(self, ip: str, ports: list[int], cfg: dict, service_detection: bool, os_detection: bool) -> None:
        timeout = int(cfg["timeout_ms"]) / 1000
        sem = asyncio.Semaphore(int(cfg["concurrency"]))
        from .discovery import RateLimiter

        limiter = RateLimiter(int(cfg["rate_per_s"]))
        states: dict[int, tuple[str, float | None]] = {}
        done = 0
        last = time.monotonic()
        retries = int(cfg.get("retries", 0))

        async def one(p: int) -> None:
            async with sem:
                for attempt in range(retries + 1):
                    await limiter.wait()
                    st = await probe_port(ip, p, timeout)
                    if st[0] != "filtered":
                        break
                states[p] = st

        tasks = [asyncio.create_task(one(p)) for p in ports]
        try:
            for fut in asyncio.as_completed(tasks):
                await fut
                done += 1
                if time.monotonic() - last > 1.5:
                    last = time.monotonic()
                    if await self._cancelled():
                        raise _Cancelled()
                    open_n = sum(1 for s, _ in states.values() if s == "open")
                    await self._update(scanned_ports=done, open_ports=open_n, progress=round(80 * done / len(ports), 1))
        except _Cancelled:
            for t in tasks:
                t.cancel()
            raise
        open_ports = sorted(p for p, (s, _) in states.items() if s == "open")
        closed = sum(1 for s, _ in states.values() if s == "closed")
        filtered = sum(1 for s, _ in states.values() if s == "filtered")
        await self._update(scanned_ports=len(ports), open_ports=len(open_ports), closed_ports=closed, filtered_ports=filtered,
                           progress=80, phase="Service detection" if service_detection and open_ports else "Saving results")
        details: dict[int, dict] = {}
        if service_detection and open_ports:
            dsem = asyncio.Semaphore(8)

            async def det(p: int) -> None:
                async with dsem:
                    details[p] = await detect_service(ip, p, max(timeout, 2.0))

            await asyncio.gather(*(det(p) for p in open_ports[:200]))
            if len(open_ports) > 200:
                self.warnings.append(f"Service detection limited to the first 200 of {len(open_ports)} open ports")
            if cfg.get("nmap_service_detection") and which("nmap"):
                await self._update(phase="nmap version detection", progress=90)
                for p, rec in (await nmap_services(ip, open_ports[:200])).items():
                    if rec.get("service") and p in details and rec.get("conf", 0) >= 5:
                        d = details[p]
                        if rec.get("product"):
                            d["product"], d["version"] = rec["product"], rec.get("version") or d.get("version")
                        if d.get("method") in (None, "port-table") or rec.get("product"):
                            d["service"] = "https" if rec["service"] == "http" and (d.get("extra") or {}).get("tls") else rec["service"]
                            d["method"] = "nmap"
                        if rec.get("extrainfo"):
                            d.setdefault("extra", {})["nmap_extrainfo"] = rec["extrainfo"]
                        if rec.get("ostype"):
                            d.setdefault("extra", {})["ostype"] = rec["ostype"]
            elif cfg.get("nmap_service_detection"):
                self.warnings.append("nmap version detection skipped: nmap is not installed")
        os_res = None
        if os_detection:
            await self._update(phase="nmap OS detection", progress=93)
            closed_port = next((p for p, (s, _) in states.items() if s == "closed"), None)
            os_res, err = await nmap_os(ip, open_ports[0] if open_ports else None, closed_port)
            if err:
                self.warnings.append(err)
        await self._update(phase="Saving results", progress=96)
        async with self.sf() as db:
            summary = await save_results(db, self.scan_id, ip, states, details, os_res)
            scan = await db.get(PortScan, self.scan_id)
            scan.status, scan.progress, scan.phase = "completed", 100, "completed"
            scan.finished_at = datetime.now(timezone.utc)
            scan.warnings = self.warnings or None
            scan.summary = {**(scan.summary or {}), **summary, "os": os_res}
            await db.commit()


class _Cancelled(Exception):
    pass


def _svc_label(service: str | None, product: str | None, version: str | None) -> str | None:
    parts = [x for x in (service, product, version) if x]
    return " ".join(parts)[:160] if parts else None


async def save_results(db: AsyncSession, scan_id: int, ip: str, states: dict[int, tuple[str, float | None]],
                       details: dict[int, dict], os_res: dict | None) -> dict:
    now = datetime.now(timezone.utc)
    dev = (await db.execute(select(Device).where(Device.ip == ip))).scalars().first()
    known = {s.port: s for s in (await db.execute(select(ServiceRecord).where(ServiceRecord.ip == ip, ServiceRecord.protocol == "tcp"))).scalars()}
    first_scan = not known and not (await db.execute(
        select(PortScan.id).where(PortScan.target == ip, PortScan.status == "completed", PortScan.id != scan_id).limit(1))).first()
    changes = {"opened": 0, "closed": 0, "service_changed": 0}
    name = (dev.name if dev else None) or ip
    ssl_days = await rule_threshold(db, "ssl_expiry", 14.0)
    for port, (state, ms) in sorted(states.items()):
        rec = known.get(port)
        if state != "open" and (rec is None or rec.state != "open"):
            continue  # only store closed/filtered results for ports that used to be open
        d = details.get(port, {})
        extra = d.get("extra") or {}
        db.add(PortResult(scan_id=scan_id, ip=ip, port=port, protocol="tcp", state=state, service=d.get("service") or PORT_NAMES.get(port),
                          product=d.get("product"), version=d.get("version"), method=d.get("method") or ("port-table" if port in PORT_NAMES else None),
                          response_ms=ms, extra=extra or None, ts=now))
        svc_label = _svc_label(d.get("service"), d.get("product"), d.get("version"))
        if rec is None:
            rec = ServiceRecord(ip=ip, device_id=dev.id if dev else None, protocol="tcp", port=port, state=state,
                                baseline=first_scan, first_seen=now, last_seen=now, last_change=now)
            db.add(rec)
            known[port] = rec
            if state == "open":
                await _change(db, ip, dev, port, "opened", None, "open", None, svc_label, first_scan, scan_id)
                changes["opened"] += 1
                if not first_scan:
                    await raise_alert(db, "new_port", f"new_port:{ip}:{port}", f"New open port {port} on {name}",
                                      f"TCP port {port} ({svc_label or 'unknown service'}) is now open on {name} ({ip}). "
                                      f"It was not open in earlier scans and is not in the service baseline.",
                                      device_id=dev.id if dev else None, details={"ip": ip, "port": port, "service": svc_label})
        else:
            old_label = _svc_label(rec.service, rec.product, rec.version)
            if rec.state != state:
                kind = "reopened" if state == "open" else state
                await _change(db, ip, dev, port, kind, rec.state, state, old_label, svc_label if state == "open" else old_label,
                              rec.baseline, scan_id)
                rec.last_change = now
                if state == "open":
                    changes["opened"] += 1
                    if not rec.baseline:
                        await raise_alert(db, "new_port", f"new_port:{ip}:{port}", f"Port {port} open again on {name}",
                                          f"TCP port {port} ({svc_label or 'unknown service'}) on {name} ({ip}) was {rec.state} and is open "
                                          f"again. It is not in the service baseline.", device_id=dev.id if dev else None,
                                          details={"ip": ip, "port": port})
                else:
                    changes["closed"] += 1
                    await resolve_alert(db, f"new_port:{ip}:{port}", note=f"port is now {state}")
                    await raise_alert(db, "port_closed", f"port_closed:{ip}:{port}", f"Port {port} {state} on {name}",
                                      f"TCP port {port} ({old_label or 'unknown service'}) on {name} ({ip}) was open and is now {state}.",
                                      device_id=dev.id if dev else None, details={"ip": ip, "port": port, "state": state})
            elif state == "open" and d.get("product") and rec.product and (d.get("product"), d.get("version")) != (rec.product, rec.version):
                await _change(db, ip, dev, port, "service_changed", "open", "open", old_label, svc_label, rec.baseline, scan_id)
                changes["service_changed"] += 1
                rec.last_change = now
                if (d.get("product") or "").split()[0:1] != (rec.product or "").split()[0:1]:
                    await raise_alert(db, "unexpected_service", f"service:{ip}:{port}", f"Service on port {port} changed on {name}",
                                      f"Port {port} on {name} ({ip}) now runs {svc_label} (was {old_label}).",
                                      device_id=dev.id if dev else None, details={"ip": ip, "port": port, "old": old_label, "new": svc_label})
            if state == "open":
                await resolve_alert(db, f"port_closed:{ip}:{port}", note="port is open again")
        rec.state = state
        rec.last_seen = now
        rec.last_scan_id = scan_id
        rec.device_id = dev.id if dev else rec.device_id
        if state == "open":
            rec.service = d.get("service") or rec.service or PORT_NAMES.get(port)
            rec.product = d.get("product") or rec.product
            rec.version = d.get("version") or rec.version
            if extra.get("banner"):
                rec.banner = extra["banner"][:512]
            tls = extra.get("tls")
            http = extra.get("http") or {}
            if tls or http:
                rec.tls = {**(tls or {}), "http_title": http.get("title"), "http_server": http.get("server"),
                           "http_status": http.get("status")}
            if tls and tls.get("days_left") is not None and ssl_days is not None:
                key = f"ssl_expiry:{ip}:{port}"
                if tls["days_left"] <= ssl_days:
                    await raise_alert(db, "ssl_expiry", key, f"TLS certificate on {name}:{port} expires in {tls['days_left']:.0f} days"
                                      if tls["days_left"] >= 0 else f"TLS certificate on {name}:{port} has expired",
                                      f"Certificate {tls.get('subject')} issued by {tls.get('issuer')} expires {tls.get('not_after')}.",
                                      device_id=dev.id if dev else None, details={"ip": ip, "port": port, **tls},
                                      severity="critical" if tls["days_left"] < 3 else None)
                else:
                    await resolve_alert(db, key, note="certificate renewed")
    # ports that used to be open but were not part of this scan's port list are left untouched
    if dev:
        dev.last_port_scan_at = now
    await db.flush()
    open_ports = sorted(p for p, (s, _) in states.items() if s == "open")
    from . import fingerprint

    banners = []
    for p in open_ports:
        d = details.get(p, {})
        x = d.get("extra") or {}
        banners += [b for b in (x.get("banner"), (x.get("http") or {}).get("server"), (x.get("http") or {}).get("title"),
                                _svc_label(None, d.get("product"), d.get("version")), x.get("ostype")) if b]
    from .netinfo import primary_network

    pn = await primary_network()
    await fingerprint.gather_and_apply(db, [ip], {ip: {"open_ports": open_ports, "banners": banners, "nmap_os": os_res}},
                                       gateway=pn.get("gateway"), docker_available=get_settings().docker_enabled)
    await emit_event(db, "port_scan_completed", f"Port scan of {name} ({ip}) completed: {len(open_ports)} open"
                     + (f", {changes['opened']} newly open, {changes['closed']} closed" if not first_scan else " (baseline created)"),
                     "info", device_id=dev.id if dev else None, details={"scan_id": scan_id, **changes, "open": open_ports[:100]})
    return {"open": open_ports[:1000], "changes": changes, "baseline_created": first_scan}


async def _change(db, ip, dev, port, change, old_state, new_state, old_svc, new_svc, in_baseline, scan_id) -> None:
    db.add(PortChange(ip=ip, device_id=dev.id if dev else None, protocol="tcp", port=port, change=change, old_state=old_state,
                      new_state=new_state, old_service=old_svc, new_service=new_svc, in_baseline=in_baseline, scan_id=scan_id))
    if change in ("opened", "reopened") and not in_baseline:
        await emit_event(db, "port_opened", f"Port {port} opened on {ip}" + (f" ({new_svc})" if new_svc else ""), "warning",
                         device_id=dev.id if dev else None, details={"ip": ip, "port": port, "service": new_svc})
    elif change in ("closed", "filtered"):
        await emit_event(db, "port_closed", f"Port {port} on {ip} is now {new_state}", "info",
                         device_id=dev.id if dev else None, details={"ip": ip, "port": port})
    elif change == "service_changed":
        await emit_event(db, "service_changed", f"Service on {ip}:{port} changed from {old_svc} to {new_svc}", "warning",
                         device_id=dev.id if dev else None, details={"ip": ip, "port": port, "old": old_svc, "new": new_svc})

