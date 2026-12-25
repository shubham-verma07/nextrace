"""Synthetic flow datagrams for verifying the collector end to end.

These packets are clearly synthetic test data (documentation addresses 198.51.100.0/24 and
203.0.113.0/24 by default). They exist to prove that UDP reaches the collector and decodes;
they are never presented as real traffic. Usage, from the NexTrace host:

    docker compose exec worker python -m app.services.flowtest --kind all
    docker compose exec worker python -m app.services.flowtest --kind sflow --host 127.0.0.1 --port 6343

or from any machine with Python 3:  python3 flowtest.py --host 192.168.1.225 --kind netflow5
"""
from __future__ import annotations

import argparse
import socket
import struct
import time

SRC, DST = "198.51.100.10", "203.0.113.20"


def netflow_v5(records: list[tuple] | None = None, sampling: int = 0) -> bytes:
    """records: (src, dst, packets, bytes, sport, dport, proto)."""
    records = records or [(SRC, DST, 10, 15000, 51515, 443, 6)]
    hdr = struct.pack("!HHIIIIBBH", 5, len(records), 0, int(time.time()), 0, 1, 0, 0, sampling & 0x3FFF | (0x4000 if sampling else 0))
    body = b""
    for src, dst, pk, by, sp, dp, proto in records:
        body += socket.inet_aton(src) + socket.inet_aton(dst) + b"\0" * 4 + struct.pack(
            "!HHIIIIHHBBBBHHBBH", 0, 0, pk, by, 0, 0, sp, dp, 0, 0, proto, 0, 0, 0, 0, 0, 0)
    return hdr + body


# template: src4, dst4, sport, dport, proto, bytes(4), packets(4)
_FIELDS = [(8, 4), (12, 4), (7, 2), (11, 2), (4, 1), (1, 4), (2, 4)]


def _data_record(src: str, dst: str, sp: int, dp: int, proto: int, by: int, pk: int) -> bytes:
    return socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!HHBII", sp, dp, proto, by, pk)


def netflow_v9(include_template: bool = True, template_id: int = 256, domain: int = 1,
               records: list[tuple] | None = None) -> bytes:
    records = records or [(SRC, DST, 51515, 443, 6, 20000, 20)]
    sets = b""
    count = 0
    if include_template:
        t = struct.pack("!HH", template_id, len(_FIELDS)) + b"".join(struct.pack("!HH", a, b) for a, b in _FIELDS)
        sets += struct.pack("!HH", 0, 4 + len(t)) + t
        count += 1
    data = b"".join(_data_record(*r) for r in records)
    pad = (4 - len(data) % 4) % 4
    sets += struct.pack("!HH", template_id, 4 + len(data) + pad) + data + b"\0" * pad
    count += len(records)
    hdr = struct.pack("!HHIIII", 9, count, 0, int(time.time()), 1, domain)
    return hdr + sets


def ipfix(include_template: bool = True, template_id: int = 300, domain: int = 7,
          records: list[tuple] | None = None) -> bytes:
    records = records or [(SRC, DST, 40000, 53, 17, 3000, 30)]
    sets = b""
    if include_template:
        t = struct.pack("!HH", template_id, len(_FIELDS)) + b"".join(struct.pack("!HH", a, b) for a, b in _FIELDS)
        sets += struct.pack("!HH", 2, 4 + len(t)) + t
    data = b"".join(_data_record(*r) for r in records)
    sets += struct.pack("!HH", template_id, 4 + len(data)) + data
    return struct.pack("!HHIII", 10, 16 + len(sets), int(time.time()), 1, domain) + sets


def sflow_v5(agent: str = "198.51.100.1", rate: int = 512, src: str = SRC, dst: str = DST, frame_len: int = 1514) -> bytes:
    eth = b"\x02" * 6 + b"\x04" * 6 + b"\x08\x00"
    ip = bytes([0x45, 0, 0, 60, 0, 0, 0, 0, 64, 6, 0, 0]) + socket.inet_aton(src) + socket.inet_aton(dst)
    tcp = struct.pack("!HH", 51515, 443) + b"\0" * 16
    hb = eth + ip + tcp
    raw = struct.pack("!IIII", 1, frame_len, 0, len(hb)) + hb + b"\0" * ((4 - len(hb) % 4) % 4)
    record = struct.pack("!II", 1, len(raw)) + raw
    body = struct.pack("!IIIIIIII", 1, 1, rate, 1000, 0, 1, 2, 1) + record
    sample = struct.pack("!II", 1, len(body)) + body
    return struct.pack("!II", 5, 1) + socket.inet_aton(agent) + struct.pack("!IIII", 0, 1, 1000, 1) + sample


def send(host: str, port: int, payload: bytes) -> None:
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(fam, socket.SOCK_DGRAM) as s:
        s.sendto(payload, (host, port))


def main() -> None:
    ap = argparse.ArgumentParser(description="Send synthetic NetFlow/IPFIX/sFlow test datagrams to a NexTrace collector")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, help="override the port (default 2055 for NetFlow/IPFIX, 6343 for sFlow)")
    ap.add_argument("--kind", default="all", choices=["all", "netflow5", "netflow9", "ipfix", "sflow", "invalid"])
    ap.add_argument("--count", type=int, default=1)
    a = ap.parse_args()
    kinds = ["netflow5", "netflow9", "ipfix", "sflow"] if a.kind == "all" else [a.kind]
    for _ in range(a.count):
        for k in kinds:
            payload = {"netflow5": netflow_v5, "netflow9": netflow_v9, "ipfix": ipfix, "sflow": sflow_v5,
                       "invalid": lambda: b"\x00\x07not-a-flow"}[k]()
            port = a.port or (6343 if k == "sflow" else 2055)
            send(a.host, port, payload)
            print(f"sent {k} ({len(payload)} bytes) to udp/{a.host}:{port}")


if __name__ == "__main__":
    main()
