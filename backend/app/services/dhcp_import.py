"""Import DHCP leases that an administrator copies from a router that has no supported read-only API.

Consumer routers such as the Airtel Xstream (ZTE) units expose their DHCP client list only in the
web UI. NexTrace does not log in to the router or scrape its HTML: the administrator copies the
table (or exports it, where the router can) and pastes it here. Accepted formats:

* CSV/TSV with a header row naming ip / mac / hostname (and optionally expires or lease time);
* plain text where each line holds one IPv4 address and one MAC address in any order, with the
  remaining words taken as the hostname (this is what copying an HTML table out of a browser gives).

Imported leases are hints only. Discovery uses them to name hosts it actually found and to pair an
IP with a MAC; a lease never makes a device "online" and never creates a device by itself.
"""
from __future__ import annotations

import csv
import io
import ipaddress
import re
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import DhcpLease
from .validation import normalize_mac

MAX_TEXT = 512 * 1024
MAX_LEASES = 4096
DEFAULT_VALIDITY = timedelta(hours=24)  # an imported lease without an expiry is used for this long

IP_RE = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
MAC_RE = re.compile(r"(?<![0-9A-Fa-f:-])([0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}|[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4})(?![0-9A-Fa-f:-])")
DURATION_RE = re.compile(r"(?:(\d+)\s*d(?:ays?)?)?\s*(?:(\d+)\s*h(?:ours?|rs?)?)?\s*(?:(\d+)\s*m(?:in(?:utes?)?)?)?\s*(?:(\d+)\s*s(?:ec(?:onds?)?)?)?", re.I)
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._ '()-]{0,62}$")
HEADER_ALIASES = {
    "ip": ("ip", "ip address", "ipaddress", "ipv4", "ipv4 address", "address"),
    "mac": ("mac", "mac address", "macaddress", "hardware address", "hw address", "physical address"),
    "hostname": ("hostname", "host name", "host", "name", "device name", "client name", "device"),
    "interface": ("port", "interface", "connection", "connection type", "connected via", "type", "band", "access type", "link"),
    "expires": ("expires", "expiry", "lease expires", "expires at", "lease time", "remaining", "time remaining", "lease remaining", "remaining time"),
}


class LeaseParseError(ValueError):
    pass


def _ipv4(v: str | None) -> str | None:
    try:
        ip = ipaddress.ip_address((v or "").strip())
    except ValueError:
        return None
    return str(ip) if ip.version == 4 and not (ip.is_loopback or ip.is_multicast or ip.is_unspecified) else None


def _hostname(v: str | None) -> str | None:
    v = (v or "").strip().strip('"')
    if not v or v in ("*", "-", "--", "unknown", "Unknown", "N/A", "n/a"):
        return None
    return v if HOST_RE.match(v) else None


IFACE_RE = re.compile(r"^(?:lan\s?\d{1,2}|eth(?:ernet)?\s?\d{0,2}|wired|ssid\s?\d{1,2}|w?lan\s?\d?\s?\(?\s?(?:2\.4|5)\s?g(?:hz)?\)?|"
                      r"(?:2\.4|5|6)\s?g(?:hz)?|wi-?fi\s?\d?|wireless|wlan\s?\d{0,2})$", re.I)


def _interface(v: str | None) -> tuple[str | None, str | None]:
    """(router interface label, wired|wireless) from the router's port/connection column."""
    v = (v or "").strip()
    if not v or not IFACE_RE.match(v):
        return None, None
    low = v.lower()
    wired = low.startswith(("lan", "eth", "wired")) and not low.startswith("wlan")
    return v[:32], "wired" if wired else "wireless"


def _expiry(v: str | None, now: datetime) -> datetime | None:
    """An absolute timestamp, or a remaining duration such as '23:59:10', '1 day 2 hours', '3600'."""
    v = (v or "").strip()
    if not v:
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y/%m/%d %H:%M:%S", "%d/%m/%Y %H:%M:%S"):
        try:
            dt = datetime.strptime(v, fmt)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    if v.isdigit():
        return now + timedelta(seconds=int(v))
    if re.fullmatch(r"\d{1,4}:\d{2}:\d{2}", v):
        h, m, s = (int(x) for x in v.split(":"))
        return now + timedelta(hours=h, minutes=m, seconds=s)
    m = DURATION_RE.fullmatch(v)
    if m and any(m.groups()):
        d, h, mi, s = (int(x or 0) for x in m.groups())
        return now + timedelta(days=d, hours=h, minutes=mi, seconds=s)
    return None


def parse_lease_text(text: str, now: datetime | None = None) -> tuple[list[dict], list[str]]:
    """Return (leases, warnings). Raises LeaseParseError for input that is clearly not a lease table."""
    now = now or datetime.now(timezone.utc)
    if len(text) > MAX_TEXT:
        raise LeaseParseError("Input is larger than 512 KB")
    if re.search(r"<\s*(html|table|tr|td|script)\b", text, re.I):
        raise LeaseParseError("Paste the table as text or CSV, not HTML source")
    warnings: list[str] = []
    out: dict[str, dict] = {}
    lines = [ln for ln in text.replace("\r", "").split("\n") if ln.strip()]
    if not lines:
        return [], []
    head = lines[0]
    delim = "\t" if "\t" in head else ("," if "," in head else (";" if ";" in head else None))
    cols: dict[str, int] = {}
    if delim:
        names = [c.strip().strip('"').lower() for c in next(csv.reader([head], delimiter=delim))]
        for key, aliases in HEADER_ALIASES.items():
            for i, n in enumerate(names):
                if n in aliases and key not in cols:
                    cols[key] = i
    if "ip" in cols and "mac" in cols:
        for n, row in enumerate(csv.reader(io.StringIO("\n".join(lines[1:])), delimiter=delim), start=2):
            get = lambda k: row[cols[k]] if k in cols and cols[k] < len(row) else None  # noqa: E731
            ip, mac = _ipv4(get("ip")), normalize_mac(get("mac"))
            if not ip or not mac:
                warnings.append(f"line {n}: skipped (no valid IPv4 and MAC)")
                continue
            iface, conn = _interface(get("interface"))
            out[ip] = {"ip": ip, "mac": mac, "hostname": _hostname(get("hostname")), "expires_at": _expiry(get("expires"), now),
                       "router_interface": iface, "connection_type": conn}
    else:
        for n, line in enumerate(lines, start=1):
            ips, macs = IP_RE.findall(line), MAC_RE.findall(line)
            ips = [i for i in (_ipv4(x) for x in ips) if i]
            if len(ips) != 1 or len(macs) != 1:
                if ips or macs:
                    warnings.append(f"line {n}: skipped (needs exactly one IPv4 and one MAC)")
                continue
            mac = normalize_mac(macs[0])
            rest = MAC_RE.sub(" ", IP_RE.sub(" ", line))
            dur = re.search(r"\b\d{1,4}:\d{2}:\d{2}\b", rest)
            exp = _expiry(dur.group(0), now) if dur else None
            if dur:
                rest = rest.replace(dur.group(0), " ")
            words = [w.strip() for w in re.split(r"[\t,;|]+|\s{2,}|\s(?=\S)", rest) if w.strip()]
            iface, conn = next(((i, c) for i, c in (_interface(w) for w in words) if i), (None, None))
            host = next((h for h in (_hostname(w) for w in words) if h and not _interface(h)[0]
                         and not re.fullmatch(r"[\d\s:.-]+|(?i:dhcp|static|yes|no|active|online|lan|wlan|port)", h)), None)
            if mac:
                out[ips[0]] = {"ip": ips[0], "mac": mac, "hostname": host, "expires_at": exp, "router_interface": iface, "connection_type": conn}
    if len(out) > MAX_LEASES:
        raise LeaseParseError(f"More than {MAX_LEASES} leases")
    if not out and lines:
        raise LeaseParseError("No leases found: each row needs an IPv4 address and a MAC address")
    return list(out.values()), warnings[:50]


async def import_leases(db: AsyncSession, text: str, source: str, user: str | None, replace: bool = True) -> dict:
    source = re.sub(r"[^A-Za-z0-9 ._-]", "", source or "router")[:64] or "router"
    leases, warnings = parse_lease_text(text)
    if replace:
        await db.execute(delete(DhcpLease).where(DhcpLease.source == source))
    else:
        await db.execute(delete(DhcpLease).where(DhcpLease.source == source, DhcpLease.ip.in_([lease["ip"] for lease in leases])))
    for lease in leases:
        db.add(DhcpLease(source=source, imported_by=user, **lease))
    await db.flush()
    enriched = await enrich_devices(db, leases)
    return {"source": source, "imported": len(leases), "enriched": enriched, "warnings": warnings}


async def enrich_devices(db: AsyncSession, leases: list[dict]) -> int:
    """Fill empty hostname / connection type on devices whose MAC matches a lease.

    Only empty fields are filled (user-maintained and discovered values win), every change is written to the
    device history, and status, last_seen and IP are never touched: a lease is not proof the device is online.
    """
    from ..models import Device, DeviceHistory

    by_mac = {lease["mac"]: lease for lease in leases if lease.get("mac")}
    if not by_mac:
        return 0
    n = 0
    for dev in (await db.execute(select(Device).where(Device.mac.in_(list(by_mac))))).scalars():
        lease, changed = by_mac[dev.mac], False
        if lease.get("hostname") and not dev.hostname:
            db.add(DeviceHistory(device_id=dev.id, field="hostname", old_value=None, new_value=lease["hostname"], actor="dhcp-import"))
            dev.hostname, changed = lease["hostname"], True
        if lease.get("connection_type") and not dev.connection_type:
            db.add(DeviceHistory(device_id=dev.id, field="connection_type", old_value=None, new_value=lease["connection_type"], actor="dhcp-import"))
            dev.connection_type, changed = lease["connection_type"], True
        if "dhcp" not in (dev.discovery_sources or []):
            dev.discovery_sources = sorted(set(dev.discovery_sources or []) | {"dhcp"})
            changed = True
        n += changed
    return n


def lease_valid(lease: DhcpLease, now: datetime) -> bool:
    if lease.expires_at:
        return lease.expires_at > now
    return lease.imported_at + DEFAULT_VALIDITY > now


async def active_leases(db: AsyncSession) -> dict[str, dict]:
    """Imported leases still valid now, keyed by IP, in the shape parse_dhcp_leases() returns."""
    now = datetime.now(timezone.utc)
    rows = (await db.execute(select(DhcpLease).order_by(DhcpLease.imported_at))).scalars().all()
    return {r.ip: {"mac": r.mac, "hostname": r.hostname, "file": f"import:{r.source}"} for r in rows if lease_valid(r, now)}
