from app.services.diagnostics import parse_ping, parse_tracepath, parse_traceroute

PING_OK = """PING 192.168.1.1 (192.168.1.1) 56(84) bytes of data.
64 bytes from 192.168.1.1: icmp_seq=1 ttl=64 time=1.20 ms
64 bytes from 192.168.1.1: icmp_seq=2 ttl=64 time=1.60 ms
64 bytes from 192.168.1.1: icmp_seq=4 ttl=64 time=1.00 ms

--- 192.168.1.1 ping statistics ---
4 packets transmitted, 3 received, 25% packet loss, time 3004ms
rtt min/avg/max/mdev = 1.000/1.266/1.600/0.249 ms
"""

PING_DEAD = """PING 192.168.1.250 (192.168.1.250) 56(84) bytes of data.
From 192.168.1.10 icmp_seq=1 Destination Host Unreachable
From 192.168.1.10 icmp_seq=2 Destination Host Unreachable

--- 192.168.1.250 ping statistics ---
2 packets transmitted, 0 received, +2 errors, 100% packet loss, time 1001ms
"""


def test_parse_ping_partial_loss():
    r = parse_ping(PING_OK, 4)
    assert (r["sent"], r["received"], r["lost"]) == (4, 3, 1)
    assert r["loss_pct"] == 25.0
    assert r["min_ms"] == 1.0 and r["max_ms"] == 1.6
    assert abs(r["avg_ms"] - 1.267) < 0.01
    # jitter = mean absolute difference of consecutive replies: (|1.6-1.2| + |1.0-1.6|) / 2
    assert abs(r["jitter_ms"] - 0.5) < 1e-9
    assert r["rtts"] == [1.2, 1.6, 1.0]


def test_parse_ping_unreachable():
    r = parse_ping(PING_DEAD, 2)
    assert r["received"] == 0 and r["loss_pct"] == 100.0
    assert r["avg_ms"] is None and r["jitter_ms"] is None
    assert any("Unreachable" in e for e in r["errors"])


TRACE = """traceroute to 8.8.8.8 (8.8.8.8), 30 hops max, 60 byte packets
 1  192.168.1.1  0.512 ms  0.480 ms  0.455 ms
 2  * * *
 3  10.10.0.1  5.101 ms 10.10.0.2  5.300 ms  5.200 ms
 4  8.8.8.8  12.001 ms  11.900 ms  12.100 ms
"""


def test_parse_traceroute():
    hops = parse_traceroute(TRACE)
    assert [h["hop"] for h in hops] == [1, 2, 3, 4]
    assert hops[0]["ip"] == "192.168.1.1" and hops[0]["loss_pct"] == 0
    assert hops[1]["status"] == "timeout" and hops[1]["ip"] is None and hops[1]["loss_pct"] == 100
    assert hops[2]["multiple_responders"] is True and hops[2]["ips"] == ["10.10.0.1", "10.10.0.2"]
    assert hops[3]["ip"] == "8.8.8.8" and hops[3]["min_ms"] == 11.9


def test_parse_traceroute_unreachable_flag():
    hops = parse_traceroute("traceroute to 192.168.1.1\n 1  192.168.1.1  0.5 ms !H  0.4 ms !H  0.4 ms !H\n")
    assert hops[0]["status"] == "unreachable" and "!H" in hops[0]["flags"]


TRACEPATH = """ 1?: [LOCALHOST]                      pmtu 1500
 1:  192.168.1.1                                           0.611ms
 1:  192.168.1.1                                           0.402ms
 2:  no reply
 3:  10.0.0.1                                              4.950ms reached
     Resume: pmtu 1500 hops 3 back 3
"""


def test_parse_tracepath():
    hops = parse_tracepath(TRACEPATH)
    by = {h["hop"]: h for h in hops}
    assert by[1]["ip"] == "192.168.1.1"
    assert by[2]["status"] == "timeout"
    assert by[3]["ip"] == "10.0.0.1"
