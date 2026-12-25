"""Unit tests for the network intelligence engine: fingerprinting, port scanning parsers,
flow decoders and settings validation. Pure functions only (no network, no database)."""
import socket
import struct
import time

import pytest

from app.services import fingerprint as fp
from app.services import flows, portscan, settings_store
from app.services.diagnostics import wol_packet


# ------------------------------------------------------------------ fingerprinting
def test_unknown_when_evidence_is_weak():
    r = fp.fingerprint(fp.FPInput(ip="10.0.0.5", ttl=64))
    assert r.device_type == "unknown"
    assert r.os_version is None  # TTL alone never gives a version


def test_gateway_flag_classifies_router():
    r = fp.fingerprint(fp.FPInput(ip="10.0.0.1", is_gateway=True, open_ports={53, 80, 443}))
    assert r.device_type in ("gateway", "router")
    assert r.type_confidence >= 60
    assert any(e for e in r.evidence)


def test_snmp_sysdescr_gives_explicit_os_version():
    assert fp.os_version_from_sysdescr("Linux nas 6.1.0-18-amd64 #1 SMP x86_64")[2] == "6.1.0-18-amd64"
    fam, name, ver = fp.os_version_from_sysdescr("RouterOS 7.14.2 (stable) on RB5009")
    assert (fam, ver) == ("network-os", "7.14.2")
    assert fp.os_version_from_sysdescr("Some appliance") == (None, None, None)


def test_printer_ports_and_banner():
    r = fp.fingerprint(fp.FPInput(ip="10.0.0.40", open_ports={9100, 631, 515}, banners=["HP LaserJet M404"]))
    assert r.device_type == "printer"


def test_confidence_combination_is_bounded():
    assert fp._combine([]) == 0
    assert 1 > fp._combine([0.9, 0.9, 0.9]) > 0.9
    assert fp.initial_ttl(57) == 64 and fp.initial_ttl(120) == 128 and fp.initial_ttl(250) == 255


def test_low_nmap_accuracy_does_not_set_version():
    r = fp.fingerprint(fp.FPInput(ip="10.0.0.9", nmap_os={"name": "Linux 5.4", "accuracy": 88, "family": "Linux", "gen": "5.X", "type": "general purpose"}))
    assert r.os_version is None


# ------------------------------------------------------------------ port scanning
def test_parse_ports_ranges_and_limits():
    assert portscan.parse_ports("22, 80,8000-8002,22", 100) == [22, 80, 8000, 8001, 8002]
    for bad in ("", "abc", "0", "70000", "10-5", "22;rm -rf /", "-5"):
        with pytest.raises(ValueError):
            portscan.parse_ports(bad, 100)
    with pytest.raises(ValueError):
        portscan.parse_ports("1-5000", 1000)


def test_common_profile_contains_required_ports():
    required = {22, 21, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 3306, 3389, 5432, 5900, 8080, 8443, 9200, 27017}
    ports, _ = portscan.ports_for("common", None, 10000)
    assert required <= set(ports)


def test_ssh_and_smtp_greetings():
    g = portscan.parse_greeting(22, b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n")
    assert g["service"] == "ssh" and g["product"] == "OpenSSH" and g["version"].startswith("9.6")
    g = portscan.parse_greeting(25, b"220 mail.example.com ESMTP Postfix\r\n")
    assert g["service"] == "smtp"


def test_mysql_handshake_greeting():
    payload = b"\x0a" + b"10.11.6-MariaDB-0+deb12u1\x00" + b"\x00" * 20
    raw = struct.pack("<I", len(payload))[:3] + b"\x00" + payload
    g = portscan.parse_greeting(3306, raw)
    assert g["service"] == "mysql" and g["product"] == "MariaDB" and g["version"] == "10.11.6"


NMAP_XML = """<?xml version="1.0"?><nmaprun><host><ports>
<port protocol="tcp" portid="80"><state state="open"/><service name="http" product="nginx" version="1.25.3" method="probed" conf="10"/></port>
<port protocol="tcp" portid="23"><state state="closed"/></port></ports>
<os><osmatch name="Linux 5.0 - 5.14" accuracy="96"><osclass type="general purpose" vendor="Linux" osfamily="Linux" osgen="5.X"/></osmatch>
<osmatch name="Linux 4.15" accuracy="90"><osclass osfamily="Linux" osgen="4.X"/></osmatch></os></host></nmaprun>"""


def test_parse_nmap_xml():
    r = portscan.parse_nmap_xml(NMAP_XML)
    assert r["ports"][80]["product"] == "nginx" and r["ports"][80]["version"] == "1.25.3"
    assert r["ports"][23]["state"] == "closed"
    assert r["os"]["accuracy"] == 96 and r["os"]["family"] == "Linux"
    assert portscan.parse_nmap_xml("not xml") == {"ports": {}, "os": None}


# ------------------------------------------------------------------ flows
def _v5(records):
    hdr = struct.pack("!HHIIIIBBH", 5, len(records), 0, int(time.time()), 0, 1, 0, 0, 0)
    body = b""
    for src, dst, pk, by, sp, dp, proto in records:
        body += socket.inet_aton(src) + socket.inet_aton(dst) + b"\0" * 4 + struct.pack(
            "!HHIIIIHHBBBBHHBBH", 0, 0, pk, by, 0, 0, sp, dp, 0, 0, proto, 0, 0, 0, 0, 0, 0)
    return hdr + body


def test_parse_netflow_v5():
    recs, _ = flows.parse_v5(_v5([("10.0.0.2", "1.1.1.1", 10, 1500, 50000, 443, 6)]))
    assert len(recs) == 1
    r = recs[0]
    assert (r["src"], r["dst"], r["bytes"], r["packets"], r["dport"], r["proto"]) == ("10.0.0.2", "1.1.1.1", 1500, 10, 443, 6)


def test_parse_v5_rejects_truncated():
    data = _v5([("10.0.0.2", "1.1.1.1", 10, 1500, 50000, 443, 6)])
    recs, _ = flows.parse_v5(data[:30])
    assert recs == []


def test_parse_sflow_scales_by_sampling_rate():
    eth = b"\x02" * 6 + b"\x04" * 6 + b"\x08\x00"
    ip = bytes([0x45, 0, 0, 60, 0, 0, 0, 0, 64, 17, 0, 0]) + socket.inet_aton("10.0.0.3") + socket.inet_aton("8.8.8.8")
    udp = struct.pack("!HHHH", 40000, 53, 40, 0)
    hb = eth + ip + udp
    raw = struct.pack("!IIII", 1, 74, 0, len(hb)) + hb + b"\0" * ((4 - len(hb) % 4) % 4)
    record = struct.pack("!II", 1, len(raw)) + raw
    body = struct.pack("!IIIIIIII", 1, 1, 256, 1000, 0, 1, 2, 1) + record
    sample = struct.pack("!II", 1, len(body)) + body
    dg = struct.pack("!II", 5, 1) + socket.inet_aton("10.0.0.254") + struct.pack("!IIII", 0, 1, 1000, 1) + sample
    recs, rate, agent = flows.parse_sflow(dg)
    assert agent == "10.0.0.254" and rate == 256
    assert recs[0]["src"] == "10.0.0.3" and recs[0]["dport"] == 53
    assert recs[0]["packets"] == 256 and recs[0]["bytes"] == 74 * 256


def test_service_port_picks_well_known_side():
    assert flows.service_port(6, 51515, 443) == 443
    assert flows.service_port(6, 443, 51515) == 443
    assert flows.service_port(1, 0, 0) == 0


# ------------------------------------------------------------------ settings & misc
def test_portscan_settings_validation():
    assert settings_store.validate_section("portscan", {"concurrency": 32})["concurrency"] == 32
    with pytest.raises(ValueError):
        settings_store.validate_section("portscan", {"concurrency": "lots"})
    with pytest.raises(ValueError):
        settings_store.validate_section("portscan", {"shell": "x"})
    with pytest.raises(ValueError):
        settings_store.validate_section("flows", {"enabled": "yes"})


def test_defaults_are_safe():
    assert settings_store.DEFAULTS["portscan"]["allow_public"] is False
    assert settings_store.DEFAULTS["portscan"]["os_detection_allowed"] is False
    assert settings_store.DEFAULTS["flows"]["enabled"] is False


def test_wol_magic_packet():
    pkt = wol_packet("AA:BB:CC:DD:EE:FF")
    assert pkt[:6] == b"\xff" * 6 and pkt[6:12] == bytes.fromhex("aabbccddeeff") and len(pkt) == 102
