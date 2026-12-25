"""Active ARP scanner using a raw AF_PACKET socket (Linux, requires CAP_NET_RAW).

Unlike reading the kernel ARP cache, this records *every* reply for each IP, so
two different MAC addresses answering for one IP is direct evidence of an IP
conflict.
"""
from __future__ import annotations

import ipaddress
import select
import socket
import struct
import time
from collections.abc import Callable
from dataclasses import dataclass, field

ETH_P_ARP = 0x0806


@dataclass
class ArpReply:
    macs: list[str] = field(default_factory=list)
    rtt_ms: float | None = None


def _mac_bytes(mac: str) -> bytes:
    return bytes(int(x, 16) for x in mac.split(":"))


def _mac_str(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)


def build_request(src_mac: str, src_ip: str, target_ip: str) -> bytes:
    smac = _mac_bytes(src_mac)
    eth = b"\xff" * 6 + smac + struct.pack("!H", ETH_P_ARP)
    arp = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + smac + socket.inet_aton(src_ip) + b"\x00" * 6 + socket.inet_aton(target_ip)
    return eth + arp


def parse_reply(frame: bytes) -> tuple[str, str] | None:
    if len(frame) < 42 or struct.unpack("!H", frame[12:14])[0] != ETH_P_ARP:
        return None
    op = struct.unpack("!H", frame[20:22])[0]
    if op != 2:
        return None
    sha = _mac_str(frame[22:28])
    spa = socket.inet_ntoa(frame[28:32])
    return spa, sha


def can_arp_scan() -> bool:
    try:
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ARP))
        s.close()
        return True
    except (PermissionError, OSError, AttributeError):
        return False


def arp_scan(
    iface: str,
    src_mac: str,
    src_ip: str,
    targets: list[str],
    rate_per_s: int = 100,
    wait_s: float = 2.0,
    rounds: int = 2,
    should_cancel: Callable[[], bool] = lambda: False,
    progress: Callable[[int], None] = lambda n: None,
) -> dict[str, ArpReply]:
    """Send ARP who-has to every target (twice by default) and collect all replies."""
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ARP))
    sock.bind((iface, 0))
    sock.setblocking(False)
    results: dict[str, ArpReply] = {}
    sent_at: dict[str, float] = {}
    tset = set(targets)
    interval = 1.0 / max(rate_per_s, 1)

    def drain(deadline: float) -> None:
        while True:
            timeout = max(0.0, deadline - time.monotonic())
            r, _, _ = select.select([sock], [], [], timeout)
            if not r:
                return
            try:
                frame = sock.recv(128)
            except BlockingIOError:
                continue
            p = parse_reply(frame)
            if not p:
                continue
            ip, mac = p
            if ip not in tset or ip == src_ip:
                continue
            rep = results.setdefault(ip, ArpReply())
            if mac not in rep.macs:
                rep.macs.append(mac)
            if rep.rtt_ms is None and ip in sent_at:
                rep.rtt_ms = round((time.monotonic() - sent_at[ip]) * 1000, 3)
            if time.monotonic() >= deadline:
                return

    try:
        done = 0
        for rnd in range(rounds):
            for ip in targets:
                if should_cancel():
                    return results
                if rnd > 0 and ip in results:
                    # second round only re-probes silent hosts, but still listens for extra replies
                    continue
                sent_at[ip] = time.monotonic()
                try:
                    sock.send(build_request(src_mac, src_ip, ip))
                except OSError:
                    pass
                drain(time.monotonic() + interval)
                if rnd == 0:
                    done += 1
                    if done % 16 == 0:
                        progress(done)
            drain(time.monotonic() + wait_s)
        progress(len(targets))
    finally:
        sock.close()
    return results


def interface_for(cidr: str, local_ifaces: list[dict]) -> tuple[str, str, str] | None:
    """Return (iface, src_ip, src_mac) when the subnet is directly connected."""
    net = ipaddress.ip_network(cidr, strict=False)
    if net.version != 4:
        return None
    for iface in local_ifaces:
        if not iface.get("mac") or iface["status"] == "down":
            continue
        for a in iface["ipv4"]:
            local_net = ipaddress.ip_network(a["network"])
            if net.subnet_of(local_net) or local_net.subnet_of(net):
                return iface["name"], a["address"], iface["mac"]
    return None
