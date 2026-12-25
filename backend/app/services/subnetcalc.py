"""Subnet calculator and CIDR capacity math (IPv4 and IPv6)."""
from __future__ import annotations

import ipaddress

from .validation import TargetError


def usable_hosts(net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> int:
    if net.version == 4:
        if net.prefixlen == 32:
            return 1
        if net.prefixlen == 31:
            return 2  # RFC 3021 point-to-point
        return net.num_addresses - 2
    # IPv6 has no broadcast; the subnet-router anycast address is usually excluded
    if net.prefixlen >= 127:
        return net.num_addresses
    return net.num_addresses - 1


def host_range(net) -> tuple[str, str]:
    if net.version == 4:
        if net.prefixlen >= 31:
            return str(net.network_address), str(net.broadcast_address)
        return str(net.network_address + 1), str(net.broadcast_address - 1)
    if net.prefixlen >= 127:
        return str(net.network_address), str(net.broadcast_address)
    return str(net.network_address + 1), str(net.broadcast_address)


def calculate(value: str) -> dict:
    value = (value or "").strip()
    if "/" not in value:
        raise TargetError("Use CIDR notation, e.g. 192.168.1.10/24 or 2001:db8::/64")
    try:
        iface = ipaddress.ip_interface(value)
    except ValueError as e:
        raise TargetError(f"Invalid CIDR: {value}") from e
    net = iface.network
    first, last = host_range(net)
    out = {
        "input": value,
        "version": net.version,
        "ip": str(iface.ip),
        "cidr": str(net),
        "prefix_length": net.prefixlen,
        "network_address": str(net.network_address),
        "first_usable": first,
        "last_usable": last,
        "address_range": f"{net.network_address} - {net.broadcast_address}",
        "total_addresses": str(net.num_addresses),
        "usable_hosts": str(usable_hosts(net)),
        "is_private": net.is_private,
    }
    if net.version == 4:
        out.update(
            {
                "subnet_mask": str(net.netmask),
                "wildcard_mask": str(net.hostmask),
                "broadcast_address": str(net.broadcast_address) if net.prefixlen < 31 else None,
                "ip_class": _ipv4_class(net.network_address),
                "binary_mask": ".".join(f"{int(o):08b}" for o in str(net.netmask).split(".")),
            }
        )
    else:
        out.update(
            {
                "subnet_mask": str(net.netmask),
                "wildcard_mask": None,
                "broadcast_address": None,
                "compressed": net.compressed,
                "exploded": net.exploded,
            }
        )
    return out


def _ipv4_class(addr: ipaddress.IPv4Address) -> str:
    first = int(str(addr).split(".")[0])
    if first < 128:
        return "A"
    if first < 192:
        return "B"
    if first < 224:
        return "C"
    if first < 240:
        return "D (multicast)"
    return "E (reserved)"
