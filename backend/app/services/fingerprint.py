"""Evidence-based device fingerprinting and classification.

Every signal (gateway route, SNMP sysDescr/sysServices, MAC vendor, hostname pattern,
open ports, service banners, IP TTL, nmap OS detection) becomes an *evidence* item that
suggests a device type or an OS family with a weight between 0 and 1. Weights for the
same suggestion are combined as independent evidence (1 - prod(1 - w)).

A device is only classified when the combined score reaches CLASSIFY_THRESHOLD; below
that it stays ``unknown`` and the weaker candidates are reported as *possible* types.
An OS *version* is only reported from sources that state it explicitly (SNMP sysDescr,
the local os-release file, or nmap OS detection with >= 95% accuracy).
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import Device, DeviceFingerprint, DeviceHistory, IPAddress, ServiceRecord
from . import oui, snmp

CLASSIFY_THRESHOLD = 0.6
OS_THRESHOLD = 0.6

DEVICE_TYPES = [
    "router", "gateway", "firewall", "switch", "managed_switch", "access_point", "server", "linux_server",
    "windows_server", "desktop", "laptop", "nas", "printer", "iot", "mobile", "virtual_machine", "docker_host", "unknown",
]
# specializations: a parent score also counts towards the child when the child is chosen
PARENT = {"gateway": "router", "managed_switch": "switch", "linux_server": "server", "windows_server": "server", "docker_host": "server"}
OS_NAMES = {"linux": "Linux", "windows": "Windows", "macos": "macOS", "ios": "iOS", "android": "Android", "bsd": "BSD",
            "network-os": "Network OS", "embedded": "Embedded", "unix-like": "Unix-like"}

VM_OUIS = {
    "000C29": "VMware", "005056": "VMware", "000569": "VMware", "001C14": "VMware", "525400": "QEMU/KVM",
    "080027": "VirtualBox", "00155D": "Microsoft Hyper-V", "00163E": "Xen", "BC2411": "Proxmox VE", "001C42": "Parallels",
}
VENDOR_RULES: list[tuple[tuple[str, ...], str, float]] = [
    (("synology", "qnap", "western digital", "buffalo", "drobo", "asustor", "netgear readynas", "terramaster"), "nas", 0.75),
    (("brother", "lexmark", "kyocera", "xerox", "ricoh", "konica", "zebra", "sharp corporation", "oki electric"), "printer", 0.7),
    (("canon", "epson", "hewlett packard enterprise"), "printer", 0.35),
    (("espressif", "tuya", "shelly", "sonoff", "itead", "philips lighting", "signify", "nest labs", "ring llc", "wyze",
      "ecobee", "hikvision", "dahua", "amazon technologies", "sonos", "roku", "tp-link smart"), "iot", 0.75),
    (("fortinet", "palo alto", "sonicwall", "watchguard", "check point", "sophos"), "firewall", 0.75),
    (("ruckus", "aruba", "cambium", "cisco meraki"), "access_point", 0.55),
    (("xiaomi communications", "oneplus", "oppo", "vivo mobile", "huawei device", "motorola mobility", "hmd global"), "mobile", 0.45),
    (("mikrotik", "routerboard", "juniper"), "router", 0.5),
]
HOSTNAME_RULES: list[tuple[str, str | None, float, str | None, float]] = [
    # pattern, type, weight, os family, os weight
    (r"^desktop-[a-z0-9]{5,}", "desktop", 0.7, "windows", 0.7),
    (r"^laptop-[a-z0-9]{5,}", "laptop", 0.75, "windows", 0.7),
    (r"macbook", "laptop", 0.8, "macos", 0.8),
    (r"(^|[-_.])(imac|mac-?mini|mac-?studio|mac-?pro)", "desktop", 0.75, "macos", 0.8),
    (r"iphone|ipad", "mobile", 0.85, "ios", 0.85),
    (r"android|galaxy|pixel-|redmi|oneplus|huawei-p|sm-[a-z]\d", "mobile", 0.75, "android", 0.7),
    (r"printer|laserjet|officejet|deskjet|^brn[0-9a-f]{6,}|^epson|^npi[0-9a-f]{6}", "printer", 0.75, None, 0),
    (r"diskstation|synology|qnap|truenas|(^|[-_.])nas($|[-_.\d])", "nas", 0.7, None, 0),
    (r"^esp[-_]|shelly|tasmota|sonoff|tuya|^wled|^hue-|chromecast|^roku|^echo-", "iot", 0.8, None, 0),
    (r"(^|[-_.])(switch|sw)\d*($|[-_.])", "switch", 0.45, None, 0),
    (r"(^|[-_.])(router|gw|gateway|rtr|fw|firewall)\d*($|[-_.])", "router", 0.45, None, 0),
    (r"(^|[-_.])(ap|wap|unifi-ap|uap)\d*($|[-_.])", "access_point", 0.45, None, 0),
    (r"(^|[-_.])(srv|server|proxmox|pve|esxi|hyperv)\d*($|[-_.])", "server", 0.5, None, 0),
    (r"docker", "docker_host", 0.4, "linux", 0.3),
]
SERVER_PORTS = {21, 25, 53, 110, 143, 389, 465, 587, 636, 993, 995, 1433, 1521, 2049, 3306, 5432, 5984, 6379, 8086, 9042,
                9200, 11211, 27017}
BANNER_RULES: list[tuple[str, str | None, float, str | None, str | None, float]] = [
    # regex on banner/server header/title, type, weight, os family, os name, os weight
    (r"openssh[_-][\d.p]+ ubuntu", None, 0, "linux", "Ubuntu Linux", 0.8),
    (r"openssh[_-][\d.p]+ debian", None, 0, "linux", "Debian Linux", 0.8),
    (r"openssh[_-][\d.p]+ raspbian", None, 0, "linux", "Raspberry Pi OS", 0.8),
    (r"openssh[_-][\d.p]+ freebsd", None, 0, "bsd", "FreeBSD", 0.8),
    (r"rosssh|routeros|mikrotik", "router", 0.85, "network-os", "MikroTik RouterOS", 0.85),
    (r"cisco[-_ ]", None, 0, "network-os", "Cisco", 0.6),
    (r"dropbear", "iot", 0.3, "embedded", "Embedded Linux", 0.5),
    (r"microsoft-iis", "windows_server", 0.7, "windows", "Windows", 0.8),
    (r"microsoft-httpapi|microsoft windows rpc", None, 0, "windows", "Windows", 0.7),
    (r"openwrt|luci", "router", 0.85, "linux", "OpenWrt", 0.85),
    (r"pfsense|opnsense", "firewall", 0.85, "bsd", "FreeBSD (pfSense/OPNsense)", 0.8),
    (r"synology|diskstation|qnap|truenas", "nas", 0.85, None, None, 0),
    (r"laserjet|officejet|deskjet|hp http server|brother|epson|lexmark|kyocera|jetdirect|cups/", "printer", 0.8, None, None, 0),
    (r"proxmox", "server", 0.85, "linux", "Proxmox VE (Debian Linux)", 0.75),
    (r"vmware esxi|vmware-authd", "server", 0.85, None, "VMware ESXi", 0.8),
    (r"portainer|docker", "docker_host", 0.5, None, None, 0),
    (r"unifi|airos", "access_point", 0.5, None, None, 0),
    (r"goahead|boa/|mini_httpd|rompager|micro_httpd|uc-httpd", "iot", 0.45, "embedded", "Embedded", 0.5),
    (r"hikvision|dahua|ip camera|webcam", "iot", 0.8, "embedded", "Embedded", 0.5),
    (r"home assistant", "server", 0.6, None, None, 0),
]
NMAP_TYPES = {"router": "router", "switch": "switch", "firewall": "firewall", "wap": "access_point", "printer": "printer",
              "storage-misc": "nas", "webcam": "iot", "phone": "mobile", "media device": "iot", "specialized": "iot",
              "broadband router": "router", "general purpose": None, "bridge": "switch", "power-device": "iot"}


@dataclass
class FPInput:
    ip: str
    mac: str | None = None
    vendor: str | None = None
    hostname: str | None = None
    ttl: int | None = None
    open_ports: set[int] = field(default_factory=set)
    banners: list[str] = field(default_factory=list)  # banners, server headers, page titles, nmap product strings
    snmp: dict | None = None  # descr, object_id, services
    is_gateway: bool = False
    is_local: bool = False
    local_os: dict | None = None  # {"name": ..., "version": ...} from os-release
    docker_available: bool = False
    nmap_os: dict | None = None  # {"name", "accuracy", "family", "gen", "type"}


@dataclass
class FPResult:
    device_type: str
    type_confidence: int
    type_source: str | None
    os_family: str | None
    os_name: str | None
    os_version: str | None
    os_confidence: int
    os_source: str | None
    evidence: list[dict]
    candidates: dict[str, int]


def _combine(weights: list[float]) -> float:
    p = 1.0
    for w in weights:
        p *= 1 - max(0.0, min(w, 0.99))
    return 1 - p


def initial_ttl(ttl: int | None) -> int | None:
    if not ttl:
        return None
    for base in (32, 64, 128, 255):
        if ttl <= base:
            return base
    return None


def os_version_from_sysdescr(descr: str | None) -> tuple[str | None, str | None, str | None]:
    """(family, name, version) when sysDescr states it explicitly."""
    d = descr or ""
    m = re.search(r"\bLinux \S+ (\d+\.\d+[\w.\-+]*)", d)
    if m:
        return "linux", "Linux", m.group(1)
    m = re.search(r"Windows Version (\d+\.\d+)(?: \(Build (\d+))?", d)
    if m:
        return "windows", "Windows", m.group(1) + (f" build {m.group(2)}" if m.group(2) else "")
    m = re.search(r"RouterOS (\d+[\d.]*)", d)
    if m:
        return "network-os", "MikroTik RouterOS", m.group(1)
    m = re.search(r"Cisco (IOS[ -]?\w*|NX-OS|Adaptive Security Appliance).*?Version ([\w.()]+)", d, re.S)
    if m:
        return "network-os", f"Cisco {m.group(1).strip()}", m.group(2).rstrip(",")
    m = re.search(r"JUNOS (\d+[\w.\-]*)", d)
    if m:
        return "network-os", "Juniper Junos", m.group(1)
    m = re.search(r"FreeBSD \S+ (\d+\.\d+[\w.\-]*)", d)
    if m:
        return "bsd", "FreeBSD", m.group(1)
    return None, None, None


def fingerprint(i: FPInput) -> FPResult:
    ev: list[dict] = []

    def add(signal: str, value, suggests: str, weight: float, source: str, kind: str = "type") -> None:
        ev.append({"signal": signal, "value": str(value)[:200] if value is not None else None, "suggests": suggests,
                   "weight": round(weight, 2), "source": source, "kind": kind})

    os_explicit: tuple[str, str, str | None, str] | None = None  # family, name, version, source

    # --- strongest structural evidence
    if i.is_local:
        if i.docker_available:
            add("monitoring host", "runs NexTrace and the Docker engine", "docker_host", 0.95, "local")
        else:
            add("monitoring host", "runs NexTrace", "linux_server", 0.9, "local")
        add("monitoring host", "Linux kernel", "linux", 0.95, "local", "os")
        if i.local_os and i.local_os.get("name"):
            os_explicit = ("linux", i.local_os["name"], i.local_os.get("version"), "local os-release")
    if i.is_gateway:
        add("default gateway", i.ip, "gateway", 0.95, "routing table")
    # --- SNMP
    if i.snmp:
        descr = i.snmp.get("descr")
        t, reason = snmp.classify_from_sys(descr, i.snmp.get("services") if isinstance(i.snmp.get("services"), int) else None)
        if t:
            w = 0.85 if "sysDescr" in (reason or "") else 0.7
            if t == "switch":
                t = "managed_switch"  # a switch that answers SNMP is managed
            add("SNMP", reason, t, w, "snmp")
        v = snmp.vendor_from_oid(i.snmp.get("object_id"))
        if v in ("Synology", "QNAP"):
            add("SNMP enterprise OID", v, "nas", 0.8, "snmp")
        if v in ("APC", "Eaton"):
            add("SNMP enterprise OID", v, "iot", 0.7, "snmp")
        fam, name, ver = os_version_from_sysdescr(descr)
        if fam:
            os_explicit = (fam, name, ver, "SNMP sysDescr")
    # --- MAC vendor
    mac_hex = (i.mac or "").replace(":", "").upper()
    if mac_hex[:6] in VM_OUIS:
        add("MAC prefix", f"{i.mac} ({VM_OUIS[mac_hex[:6]]})", "virtual_machine", 0.9, "oui")
    elif mac_hex.startswith("0242"):
        add("MAC prefix", f"{i.mac} (Docker bridge default 02:42)", "virtual_machine", 0.7, "oui")
    elif mac_hex and int(mac_hex[:2], 16) & 0x02:
        add("MAC address", "locally administered (randomized) - common on phones and laptops with MAC privacy", "mobile", 0.3, "oui")
    v = (i.vendor or "").lower()
    if v and not v.startswith("locally administered"):
        for needles, t, w in VENDOR_RULES:
            if any(n in v for n in needles):
                add("MAC vendor", i.vendor, t, w, "oui")
                break
        if "raspberry pi" in v:
            add("MAC vendor", i.vendor, "linux", 0.6, "oui", "os")
        if "apple" in v:
            add("MAC vendor", i.vendor, "macos", 0.25, "oui", "os")  # Apple also makes iOS devices
    # --- hostname
    h = (i.hostname or "").lower()
    if h:
        for pat, t, w, fam, fw in HOSTNAME_RULES:
            if re.search(pat, h):
                if t:
                    add("hostname", i.hostname, t, w, "hostname")
                if fam:
                    add("hostname", i.hostname, fam, fw, "hostname", "os")
                break
    # --- ports
    p = i.open_ports
    if p:
        if 9100 in p:
            add("open port", "9100 (JetDirect raw printing)", "printer", 0.8, "port scan")
        elif {515, 631} <= p:
            add("open ports", "515 + 631 (LPD + IPP)", "printer", 0.6, "port scan")
        if 62078 in p:
            add("open port", "62078 (Apple lockdown service)", "mobile", 0.85, "port scan")
            add("open port", "62078 (Apple lockdown service)", "ios", 0.8, "port scan", "os")
        if {2375, 2376} & p:
            add("open port", "Docker Engine API (2375/2376)", "docker_host", 0.8, "port scan")
        if 8006 in p:
            add("open port", "8006 (Proxmox VE web UI)", "server", 0.75, "port scan")
        if 902 in p:
            add("open port", "902 (VMware authd)", "server", 0.7, "port scan")
        if 7547 in p:
            add("open port", "7547 (TR-069 CPE management)", "router", 0.55, "port scan")
        if 554 in p:
            add("open port", "554 (RTSP video)", "iot", 0.5, "port scan")
        if {1883, 8883} & p:
            add("open port", "MQTT", "iot", 0.35, "port scan")
        if {88, 389, 3268} <= p or {88, 389, 445} <= p:
            add("open ports", "Kerberos + LDAP (domain controller)", "windows_server", 0.85, "port scan")
        if {135, 139, 445} <= p:
            add("open ports", "135 + 139 + 445 (MSRPC/NetBIOS/SMB)", "windows", 0.7, "port scan", "os")
        if 3389 in p:
            add("open port", "3389 (RDP)", "windows", 0.6, "port scan", "os")
        if {5000, 5001} <= p:
            add("open ports", "5000 + 5001 (NAS web UI)", "nas", 0.4, "port scan")
        srv = sorted(p & SERVER_PORTS)
        if len(srv) >= 2:
            add("open ports", f"server services on {', '.join(map(str, srv[:6]))}", "server", min(0.5 + 0.1 * len(srv), 0.85), "port scan")
        elif len(srv) == 1:
            add("open port", f"server service on {srv[0]}", "server", 0.4, "port scan")
        if 22 in p and not ({135, 139, 445, 3389} & p):
            add("open port", "22 (SSH) without Windows services", "unix-like", 0.35, "port scan", "os")
    # --- banners / HTTP server headers / titles
    seen_banner_rules: set[int] = set()
    for b in i.banners:
        bl = b.lower()
        for idx, (pat, t, w, fam, name, fw) in enumerate(BANNER_RULES):
            if idx in seen_banner_rules or not re.search(pat, bl):
                continue
            seen_banner_rules.add(idx)
            if t:
                add("service banner", b, t, w, "service detection")
            if fam:
                add("service banner", b, fam, fw, "service detection", "os")
                if name and not os_explicit:
                    ev[-1]["name"] = name
    # --- TTL
    base = initial_ttl(i.ttl)
    if base == 64:
        add("IP TTL", f"{i.ttl} (initial 64)", "unix-like", 0.3, "icmp", "os")
    elif base == 128:
        add("IP TTL", f"{i.ttl} (initial 128)", "windows", 0.45, "icmp", "os")
    elif base == 255:
        add("IP TTL", f"{i.ttl} (initial 255)", "network-os", 0.4, "icmp", "os")
    # --- nmap OS detection
    nos = i.nmap_os
    if nos and nos.get("accuracy"):
        acc = int(nos["accuracy"]) / 100
        fam = _family_from_text(f"{nos.get('family') or ''} {nos.get('name') or ''}")
        if fam:
            add("nmap OS detection", f"{nos.get('name')} ({nos['accuracy']}%)", fam, acc * 0.9, "nmap", "os")
            ev[-1]["name"] = nos.get("name")
            if acc >= 0.95 and nos.get("gen") and not os_explicit:
                os_explicit = (fam, nos.get("family") or nos.get("name"), nos.get("gen"), f"nmap OS detection ({nos['accuracy']}%)")
        t = NMAP_TYPES.get((nos.get("type") or "").lower())
        if t:
            add("nmap OS detection", f"device class '{nos.get('type')}'", t, acc * 0.75, "nmap")

    # --- combine type evidence
    scores: dict[str, float] = {}
    for t in DEVICE_TYPES:
        ws = [e["weight"] for e in ev if e["kind"] == "type" and e["suggests"] == t]
        if ws:
            scores[t] = _combine(ws)
    # OS evidence
    os_scores: dict[str, float] = {}
    for e in ev:
        if e["kind"] == "os":
            os_scores.setdefault(e["suggests"], 0)
    for fam in list(os_scores):
        os_scores[fam] = _combine([e["weight"] for e in ev if e["kind"] == "os" and e["suggests"] == fam])
    # unix-like evidence supports linux/macos/bsd/ios/android if one of them is otherwise indicated
    if "unix-like" in os_scores:
        specific = [f for f in ("linux", "macos", "bsd", "ios", "android") if f in os_scores]
        if specific:
            best_specific = max(specific, key=lambda f: os_scores[f])
            os_scores[best_specific] = _combine([os_scores[best_specific], os_scores.pop("unix-like")])
    os_family = os_name = os_version = os_source = None
    os_conf = 0.0
    if os_explicit:
        os_family, os_name, os_version, os_source = os_explicit
        os_conf = max(0.9, os_scores.get(os_family, 0))
    elif os_scores:
        os_family = max(os_scores, key=lambda f: os_scores[f])
        os_conf = os_scores[os_family]
        if os_conf < OS_THRESHOLD:
            os_family = None
        else:
            named = [e for e in ev if e["kind"] == "os" and e["suggests"] == os_family and e.get("name")]
            os_name = (max(named, key=lambda e: e["weight"])["name"] if named else OS_NAMES.get(os_family, os_family))
            src = max((e for e in ev if e["kind"] == "os" and e["suggests"] == os_family), key=lambda e: e["weight"])
            os_source = src["source"]

    # specializations inherit their parent's evidence
    for child, parent in PARENT.items():
        if child in scores and parent in scores:
            scores[child] = _combine([scores[child], scores[parent]])
    # server + confident OS => linux/windows server
    if "server" in scores and os_family in ("linux", "windows") and os_conf >= OS_THRESHOLD:
        spec = f"{os_family}_server"
        scores[spec] = max(scores.get(spec, 0), _combine([scores["server"], 0.3]))
    best = max(scores, key=lambda t: scores[t]) if scores else None
    candidates = {t: int(round(s * 100)) for t, s in sorted(scores.items(), key=lambda kv: -kv[1])}
    if best and scores[best] >= CLASSIFY_THRESHOLD:
        top = max((e for e in ev if e["kind"] == "type" and e["suggests"] in (best, PARENT.get(best))), key=lambda e: e["weight"])
        dtype, tconf, tsrc = best, int(round(scores[best] * 100)), f"{top['signal']}: {top['value']}"[:128]
    else:
        dtype, tconf, tsrc = "unknown", int(round(scores[best] * 100)) if best else 0, None
    return FPResult(dtype, tconf, tsrc, os_family, os_name, os_version, int(round(os_conf * 100)) if os_family else 0,
                    os_source, ev, candidates)


def _family_from_text(t: str) -> str | None:
    t = t.lower()
    for needle, fam in (("windows", "windows"), ("ios", "ios"), ("iphone", "ios"), ("android", "android"),
                        ("mac os", "macos"), ("macos", "macos"), ("os x", "macos"), ("freebsd", "bsd"), ("openbsd", "bsd"),
                        ("routeros", "network-os"), ("cisco", "network-os"), ("junos", "network-os"), ("linux", "linux"),
                        ("embedded", "embedded")):
        if needle in t:
            return fam
    return None


# --------------------------------------------------------------------------- persistence
async def gather_and_apply(db: AsyncSession, ips: list[str], extras: dict[str, dict] | None = None, *,
                           gateway: str | None = None, local_ips: set[str] | None = None, docker_available: bool = False,
                           local_os: dict | None = None) -> dict[str, FPResult]:
    """Recompute fingerprints for `ips` from everything stored, plus per-IP `extras`
    (ttl, snmp, open_ports, banners, nmap_os) collected by the caller, then persist them."""
    if not ips:
        return {}
    extras = extras or {}
    local_ips = local_ips or set()
    recs = {r.ip: r for r in (await db.execute(select(IPAddress).where(IPAddress.ip.in_(ips)))).scalars()}
    devs: dict[str, Device] = {d.ip: d for d in (await db.execute(select(Device).where(Device.ip.in_(ips)))).scalars()}
    fps = {f.ip: f for f in (await db.execute(select(DeviceFingerprint).where(DeviceFingerprint.ip.in_(ips)))).scalars()}
    svc: dict[str, list[ServiceRecord]] = {}
    for s in (await db.execute(select(ServiceRecord).where(ServiceRecord.ip.in_(ips)))).scalars():
        svc.setdefault(s.ip, []).append(s)
    out: dict[str, FPResult] = {}
    now = datetime.now(timezone.utc)
    for ip in ips:
        x = extras.get(ip, {})
        rec, dev, old = recs.get(ip), devs.get(ip), fps.get(ip)
        open_ports = set(x.get("open_ports") or [])
        banners = list(x.get("banners") or [])
        for s in svc.get(ip, []):
            if s.state == "open":
                open_ports.add(s.port)
                for b in (s.banner, " ".join(filter(None, [s.product, s.version])), (s.tls or {}).get("http_title"),
                          (s.tls or {}).get("http_server")):
                    if b:
                        banners.append(b)
        snmp_info = x.get("snmp") or ((dev.snmp_info if dev and dev.snmp_info else None))
        nmap_os = x.get("nmap_os") or ((old.candidates or {}).get("_nmap_os") if old and old.candidates else None)
        mac = (rec.mac if rec else None) or (dev.mac if dev else None)
        i = FPInput(
            ip=ip, mac=mac, vendor=(rec.vendor if rec else None) or (dev.vendor if dev else None) or oui.lookup(mac),
            hostname=x.get("hostname") or (rec.hostname if rec else None) or (dev.hostname if dev else None),
            ttl=x.get("ttl") or (old.ttl if old else None), open_ports=open_ports, banners=banners, snmp=snmp_info,
            is_gateway=bool(gateway and ip == gateway) or bool(dev and dev.is_gateway), is_local=ip in local_ips,
            docker_available=docker_available, local_os=local_os if ip in local_ips else None, nmap_os=nmap_os,
        )
        r = fingerprint(i)
        out[ip] = r
        cands = dict(r.candidates)
        if nmap_os:
            cands["_nmap_os"] = nmap_os  # type: ignore[assignment]
        values = dict(ip=ip, mac=mac, device_type=r.device_type, type_confidence=r.type_confidence, type_source=r.type_source,
                      os_family=r.os_family, os_name=r.os_name, os_version=r.os_version, os_confidence=r.os_confidence,
                      os_source=r.os_source, ttl=i.ttl, evidence=r.evidence, candidates=cands, updated_at=now)
        stmt = insert(DeviceFingerprint).values(**values)
        await db.execute(stmt.on_conflict_do_update(index_elements=["ip"], set_={k: v for k, v in values.items() if k != "ip"}))
        if rec is not None:
            if r.device_type != "unknown":
                rec.device_type = r.device_type
            rec.type_confidence = r.type_confidence if r.device_type != "unknown" else None
            rec.os_family = r.os_family
        if dev is not None:
            if not dev.type_locked and r.device_type != "unknown" and dev.device_type != r.device_type:
                db.add(DeviceHistory(device_id=dev.id, field="device_type", old_value=dev.device_type, new_value=r.device_type,
                                     actor="fingerprint"))
                dev.device_type = r.device_type
            if not dev.type_locked:
                dev.type_confidence = r.type_confidence if r.device_type != "unknown" else None
                dev.type_source = r.type_source
            if r.os_family:
                dev.os_family, dev.os_name, dev.os_confidence, dev.os_source = r.os_family, r.os_name, r.os_confidence, r.os_source
                dev.os_version = r.os_version
            seen_name = x.get("hostname")  # only names learned from DNS/mDNS/DHCP/SNMP during discovery
            if seen_name and dev.hostname != seen_name:
                if dev.hostname:
                    db.add(DeviceHistory(device_id=dev.id, field="hostname", old_value=dev.hostname, new_value=seen_name,
                                         actor="discovery"))
                dev.hostname = seen_name
    await db.flush()
    return out


def is_private(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False
