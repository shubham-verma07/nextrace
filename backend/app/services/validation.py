"""Input validation for anything that becomes a network target or a subprocess argument.

Nothing user-supplied is ever passed to a shell. Subprocesses are spawned with
argument vectors, and every argument is validated here first.
"""
from __future__ import annotations

import asyncio
import ipaddress
import re
import socket

from fastapi import HTTPException

HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,62})(?:\.(?!-)[A-Za-z0-9_-]{1,63})*\.?$")
MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")


class TargetError(HTTPException):
    def __init__(self, msg: str):
        super().__init__(400, msg)


def normalize_mac(mac: str | None) -> str | None:
    if not mac:
        return None
    m = mac.strip().lower().replace("-", ":").replace(".", "")
    if ":" not in m and len(m) == 12:
        m = ":".join(m[i : i + 2] for i in range(0, 12, 2))
    parts = m.split(":")
    if len(parts) == 6:
        m = ":".join(p.zfill(2) for p in parts)
    if not MAC_RE.match(m) or m in {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}:
        return None
    return m


def parse_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    try:
        return ipaddress.ip_address(value.strip())
    except ValueError as e:
        raise TargetError(f"Invalid IP address: {value!r}") from e


def parse_cidr(value: str, strict: bool = False) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    try:
        return ipaddress.ip_network(value.strip(), strict=strict)
    except ValueError as e:
        raise TargetError(f"Invalid CIDR: {value!r}") from e


def is_hostname(value: str) -> bool:
    return bool(HOSTNAME_RE.match(value)) and not value.startswith("-")


def ip_is_private(ip: ipaddress._BaseAddress) -> bool:
    """RFC1918, CGNAT, link-local, ULA and loopback count as local."""
    if ip.version == 4:
        return ip.is_private or ip in ipaddress.ip_network("100.64.0.0/10") or ip.is_loopback
    return ip.is_private or ip.is_link_local or ip.is_loopback


def ip_is_forbidden(ip: ipaddress._BaseAddress) -> str | None:
    if ip.is_multicast:
        return "multicast addresses are not allowed"
    if ip.is_unspecified:
        return "unspecified address is not allowed"
    if ip.version == 4 and ip == ipaddress.IPv4Address("255.255.255.255"):
        return "broadcast address is not allowed"
    if ip.is_reserved and ip.version == 4:
        return "reserved address range is not allowed"
    return None


async def resolve_host(host: str, family: int = 0) -> list[str]:
    loop = asyncio.get_running_loop()
    try:
        infos = await asyncio.wait_for(
            loop.getaddrinfo(host, None, family=family, type=socket.SOCK_STREAM), timeout=5
        )
    except (socket.gaierror, asyncio.TimeoutError) as e:
        raise TargetError(f"Could not resolve {host!r}") from e
    out: list[str] = []
    for info in infos:
        addr = info[4][0]
        if addr not in out:
            out.append(addr)
    return out


async def validate_target(
    value: str,
    allow_public: bool,
    family: str | None = None,
) -> tuple[str, str]:
    """Validate a diagnostic target. Returns (cleaned_target, resolved_ip)."""
    value = (value or "").strip()
    if not value or len(value) > 253:
        raise TargetError("Target is required")
    if value.startswith("-"):
        raise TargetError("Invalid target")
    try:
        ip = ipaddress.ip_address(value)
        resolved = [str(ip)]
    except ValueError:
        if not is_hostname(value):
            raise TargetError("Target must be an IP address or a valid hostname")
        fam = {"4": socket.AF_INET, "6": socket.AF_INET6}.get(family or "", 0)
        resolved = await resolve_host(value, fam)
    if family in {"4", "6"}:
        resolved = [r for r in resolved if ipaddress.ip_address(r).version == int(family)] or resolved
    first = ipaddress.ip_address(resolved[0])
    if reason := ip_is_forbidden(first):
        raise TargetError(reason)
    if not allow_public and not ip_is_private(first):
        raise TargetError("Public targets are disabled by the diagnostics policy (Settings > Diagnostics)")
    return value, str(first)


def validate_scan_range(
    cidr: str, allow_public: bool, max_hosts: int
) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    net = parse_cidr(cidr)
    if net.version == 6:
        if net.prefixlen < 120:
            raise TargetError("IPv6 discovery is limited to /120 or smaller ranges")
    if net.num_addresses > max_hosts + 2:
        raise TargetError(
            f"Range {net} has {net.num_addresses} addresses; the configured maximum is {max_hosts}"
        )
    if not allow_public and not ip_is_private(net.network_address):
        raise TargetError("Discovery is limited to private/local networks (Settings > Discovery)")
    if net.network_address.is_multicast or net.network_address.is_unspecified:
        raise TargetError("Invalid scan range")
    return net


def validate_port(port: int) -> int:
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise TargetError("Port must be between 1 and 65535")
    return port
