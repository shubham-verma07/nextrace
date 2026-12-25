"""Stable device identity.

Identity order (strongest first):
  1. MAC address, when it is a reliable unicast hardware address;
  2. the existing device record (its UUID / id), e.g. a device a user registered by IP;
  3. the IP address, as a *temporary* identity for hosts whose MAC cannot be seen (routed hosts,
     ICMP-only answers). Such a record is upgraded to a MAC identity as soon as the MAC is observed.

Rules that keep the inventory honest:
  * two devices are never merged because they share a hostname or a vendor;
  * a locally administered ("randomized") MAC is flagged: it still identifies the interface that uses it,
    but a *new* randomized MAC is not proof that a physically new device appeared, and the fact that two
    records exist is not proof that they are the same device either, so nothing is merged on that basis;
  * multicast/broadcast/all-zero MACs are never used as an identity.
"""
from __future__ import annotations

from dataclasses import dataclass

from .validation import normalize_mac

INVALID_MACS = {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}


def is_locally_administered(mac: str | None) -> bool:
    m = normalize_mac(mac)
    return bool(m) and bool(int(m[:2], 16) & 0x02)


def is_multicast(mac: str | None) -> bool:
    m = normalize_mac(mac)
    return bool(m) and bool(int(m[:2], 16) & 0x01)


def usable_mac(mac: str | None) -> str | None:
    """Normalized MAC when it can serve as a device identity, else None."""
    m = normalize_mac(mac)
    if not m or m in INVALID_MACS or is_multicast(m):
        return None
    return m


@dataclass
class MacInfo:
    mac: str | None
    randomized: bool
    reliable: bool
    note: str | None


def describe_mac(mac: str | None) -> MacInfo:
    m = usable_mac(mac)
    if not m:
        return MacInfo(None, False, False, "no usable MAC address" if mac else None)
    if is_locally_administered(m):
        return MacInfo(m, True, False,
                       "locally administered (randomized or virtual) MAC: it identifies this interface, but a new randomized "
                       "MAC does not prove a new physical device, and NexTrace does not merge it with other records")
    return MacInfo(m, False, True, None)


@dataclass
class Resolution:
    """Outcome of matching one discovered (ip, mac) observation against the device inventory."""
    device_id: int | None  # matched device, None = a new identity is needed
    action: str  # matched|ip_changed|mac_learned|new|reassigned
    previous_ip: str | None = None
    displaced_device_id: int | None = None  # device that previously held this IP under a different MAC
    reason: str = ""


def resolve(ip: str, mac: str | None, by_mac: dict, by_ip: dict) -> Resolution:
    """Match an observation to a device.

    ``by_mac`` maps MAC -> device, ``by_ip`` maps IP -> device (objects with ``id``, ``ip``, ``mac``, ``origin``,
    ``identity_source`` attributes). Pure function so it can be unit tested without a database.
    """
    m = usable_mac(mac)
    at_ip = by_ip.get(ip)
    if m and m in by_mac:
        dev = by_mac[m]
        if dev.ip != ip and not getattr(dev, "inventory_only", False):
            displaced = at_ip.id if at_ip is not None and at_ip.id != dev.id else None
            return Resolution(dev.id, "ip_changed", previous_ip=dev.ip, displaced_device_id=displaced,
                              reason=f"MAC {m} was last seen at {dev.ip}" if dev.ip else f"MAC {m} had released its address")
        return Resolution(dev.id, "matched", reason=f"MAC {m}")
    if at_ip is not None:
        if not m:
            return Resolution(at_ip.id, "matched", reason=f"IP {ip} (no MAC observed)")
        if not at_ip.mac:
            # device known only by IP (temporary identity or manually registered without MAC): learn the MAC
            return Resolution(at_ip.id, "mac_learned", reason=f"device at {ip} had no MAC recorded")
        # a different MAC now answers on this IP
        if at_ip.origin == "manual" or at_ip.identity_source == "manual":
            # the IP is the user's chosen identity for this device (e.g. a monitored server): NIC replaced
            return Resolution(at_ip.id, "matched", reason=f"manually registered device at {ip}; MAC changed {at_ip.mac} -> {m}")
        return Resolution(None, "reassigned", displaced_device_id=at_ip.id,
                          reason=f"{ip} moved from MAC {at_ip.mac} to {m}: a different device took the address")
    return Resolution(None, "new", reason="no device with this MAC or IP")
