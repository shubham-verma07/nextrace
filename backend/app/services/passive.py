"""Passive layer-2 listening on the LAN interface (requires CAP_NET_RAW, nothing is ever sent).

* DHCP: clients broadcast DHCPDISCOVER / DHCPREQUEST when they join or reboot. Because broadcasts are flooded
  to every port of a switch (managed or unmanaged), the monitoring host hears them and learns each client's
  MAC, requested IP, hostname (option 12) and vendor class (option 60). This is how hostnames are learned on
  networks whose router (e.g. an ISP fibre router) neither exports its lease table nor answers reverse DNS.
  Unicast lease renewals are not visible, so this is a best-effort source.
* LLDP: managed switches, routers and some APs announce themselves every ~30 s. A received LLDP frame proves
  which device and port the monitoring host is *directly* attached to. Unmanaged switches do not send LLDP.

A kernel BPF filter keeps the DHCP socket from receiving any other traffic.
"""
from __future__ import annotations

import ctypes
import logging
import select
import socket
import struct
import threading
import time
from collections.abc import Callable

log = logging.getLogger("nextrace.passive")

ETH_P_IP = 0x0800
ETH_P_LLDP = 0x88CC
SO_ATTACH_FILTER = 26

# classic BPF: IPv4, UDP, not a fragment, destination port 67 (DHCP server port: client broadcasts)
DHCP_BPF = [
    (0x28, 0, 0, 12),      # ldh [12]            ethertype
    (0x15, 0, 8, 0x0800),  # jeq IPv4            else reject
    (0x30, 0, 0, 23),      # ldb [23]            IP protocol
    (0x15, 0, 6, 17),      # jeq UDP             else reject
    (0x28, 0, 0, 20),      # ldh [20]            flags/fragment offset
    (0x45, 4, 0, 0x1FFF),  # jset fragment       -> reject
    (0xB1, 0, 0, 14),      # ldxb 4*([14]&0xf)   IP header length
    (0x48, 0, 0, 16),      # ldh [x+16]          UDP destination port
    (0x15, 0, 1, 67),      # jeq 67              else reject
    (0x06, 0, 0, 0xFFFF),  # ret accept
    (0x06, 0, 0, 0),       # ret reject
]


def _mac(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)


def parse_dhcp(frame: bytes) -> dict | None:
    """Parse an Ethernet/IPv4/UDP DHCP client message. Returns None for anything else."""
    if len(frame) < 14 + 20 + 8 + 240 or struct.unpack("!H", frame[12:14])[0] != ETH_P_IP:
        return None
    ihl = (frame[14] & 0x0F) * 4
    if frame[23] != 17:
        return None
    udp = 14 + ihl
    if struct.unpack("!H", frame[udp + 2:udp + 4])[0] != 67:
        return None
    b = frame[udp + 8:]
    if len(b) < 240 or b[0] != 1 or b[236:240] != b"\x63\x82\x53\x63":  # BOOTREQUEST + magic cookie
        return None
    htype, hlen = b[1], b[2]
    if htype != 1 or hlen != 6:
        return None
    out: dict = {"mac": _mac(b[28:34]), "ciaddr": socket.inet_ntoa(b[12:16])}
    i = 240
    while i < len(b):
        code = b[i]
        if code == 255:
            break
        if code == 0:
            i += 1
            continue
        if i + 1 >= len(b):
            break
        ln = b[i + 1]
        val = b[i + 2:i + 2 + ln]
        i += 2 + ln
        if code == 53 and ln == 1:
            out["msg_type"] = {1: "discover", 3: "request", 4: "decline", 7: "release", 8: "inform"}.get(val[0], str(val[0]))
        elif code == 12:
            out["hostname"] = val.decode("utf-8", "replace").strip("\x00").strip()[:255] or None
        elif code == 50 and ln == 4:
            out["requested_ip"] = socket.inet_ntoa(val)
        elif code == 60:
            out["vendor_class"] = val.decode("ascii", "replace")[:128]
        elif code == 55:
            out["param_list"] = list(val)[:40]  # DHCP fingerprint (option order identifies OS families)
    ip = out.get("requested_ip") or (out["ciaddr"] if out["ciaddr"] != "0.0.0.0" else None)
    out["ip"] = ip
    return out


def parse_lldp(frame: bytes) -> dict | None:
    if len(frame) < 16 or struct.unpack("!H", frame[12:14])[0] != ETH_P_LLDP:
        return None
    out: dict = {"src_mac": _mac(frame[6:12])}
    i = 14
    while i + 2 <= len(frame):
        hdr = struct.unpack("!H", frame[i:i + 2])[0]
        t, ln = hdr >> 9, hdr & 0x1FF
        v = frame[i + 2:i + 2 + ln]
        i += 2 + ln
        if t == 0:
            break
        if t == 1 and v:
            sub, data = v[0], v[1:]
            out["chassis_id"] = _mac(data) if sub == 4 and len(data) == 6 else data.decode("utf-8", "replace")
        elif t == 2 and v:
            sub, data = v[0], v[1:]
            out["port_id"] = _mac(data) if sub == 3 and len(data) == 6 else data.decode("utf-8", "replace")
        elif t == 4:
            out["port_description"] = v.decode("utf-8", "replace")
        elif t == 5:
            out["system_name"] = v.decode("utf-8", "replace")
        elif t == 6:
            out["system_description"] = v.decode("utf-8", "replace")[:255]
        elif t == 8 and len(v) >= 2:
            alen = v[0]
            if alen == 5 and v[1] == 1:  # IPv4 management address
                out["mgmt_ip"] = socket.inet_ntoa(v[2:6])
    return out


def _attach_bpf(sock: socket.socket, prog: list[tuple[int, int, int, int]]) -> object:
    buf = ctypes.create_string_buffer(b"".join(struct.pack("HBBI", *ins) for ins in prog))
    fprog = struct.pack("HL", len(prog), ctypes.addressof(buf))
    sock.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, fprog)
    return buf  # keep alive while the socket lives


class PassiveListener:
    """Background thread; observations are queued and drained by the worker."""

    def __init__(self, iface: str, on_obs: Callable[[dict], None]):
        self.iface = iface
        self.on_obs = on_obs
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.error: str | None = None
        self.counts = {"dhcp": 0, "lldp": 0}
        self.started_at: float | None = None

    def start(self) -> bool:
        socks = []
        try:
            d = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_IP))
            self._bpf = _attach_bpf(d, DHCP_BPF)
            d.bind((self.iface, 0))
            socks.append(("dhcp", d))
            ll = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_LLDP))
            ll.bind((self.iface, 0))
            socks.append(("lldp", ll))
        except (PermissionError, OSError, AttributeError) as e:
            for _, s in socks:
                s.close()
            self.error = f"{type(e).__name__}: {e}"
            return False
        self._socks = socks
        self.started_at = time.time()
        self._thread = threading.Thread(target=self._loop, name=f"passive-{self.iface}", daemon=True)
        self._thread.start()
        return True

    def _loop(self) -> None:
        by_fd = {s.fileno(): (k, s) for k, s in self._socks}
        try:
            while not self._stop.is_set():
                r, _, _ = select.select([s for _, s in self._socks], [], [], 1.0)
                for s in r:
                    kind, sock = by_fd[s.fileno()]
                    try:
                        frame = sock.recv(2048)
                    except OSError:
                        continue
                    obs = parse_dhcp(frame) if kind == "dhcp" else parse_lldp(frame)
                    if obs:
                        obs["kind"] = kind
                        self.counts[kind] += 1
                        try:
                            self.on_obs(obs)
                        except Exception:  # noqa: BLE001
                            log.exception("passive observation handler failed")
        finally:
            for _, s in self._socks:
                s.close()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=3)

    @property
    def alive(self) -> bool:
        return bool(self._thread and self._thread.is_alive())
