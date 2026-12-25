"""Flow collector lifecycle and health over real UDP sockets on 127.0.0.1 (no database except the flush test)."""
from __future__ import annotations

import asyncio
import socket

import pytest

from app.services import flows, flowtest
from app.services.settings_store import validate_section


def free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def cfg(nf: int, sf: int, **kw) -> dict:
    return {"enabled": True, "bind_address": "127.0.0.1", "netflow_port": nf, "sflow_port": sf, "allowed_exporters": [], **kw}


async def settle(c: flows.FlowCollector, n: int, timeout: float = 2.0) -> None:
    for _ in range(int(timeout / 0.01)):
        if c.packets_total >= n:
            return
        await asyncio.sleep(0.01)
    raise AssertionError(f"collector received {c.packets_total} datagrams, expected {n}")


@pytest.fixture
async def collector():
    c = flows.FlowCollector(session_factory=None)
    yield c
    await c.stop()


async def test_disabled_status(collector):
    await collector.ensure({"enabled": False, "bind_address": "0.0.0.0", "netflow_port": 2055, "sflow_port": 6343})
    assert collector.health() == "disabled"
    assert collector.status()["listeners"] == []


async def test_healthy_listener_without_exporters_is_waiting_not_error(collector):
    nf, sf = free_udp_port(), free_udp_port()
    await collector.ensure(cfg(nf, sf))
    st = collector.status()
    assert st["health"] == "waiting_for_exporters"
    assert st["last_error"] is None
    assert {l["state"] for l in st["listeners"]} == {"waiting_for_exporters"}
    assert len(st["listening"]) == 2


async def test_receives_all_four_protocols_and_scales_sampling(collector):
    nf, sf = free_udp_port(), free_udp_port()
    await collector.ensure(cfg(nf, sf))
    flowtest.send("127.0.0.1", nf, flowtest.netflow_v5(sampling=10))
    flowtest.send("127.0.0.1", nf, flowtest.netflow_v9())
    flowtest.send("127.0.0.1", nf, flowtest.ipfix())
    flowtest.send("127.0.0.1", sf, flowtest.sflow_v5(rate=512, frame_len=1000))
    await settle(collector, 4)
    st = collector.status()
    assert st["health"] == "receiving"
    assert st["records_total"] == 4 and st["invalid_packets"] == 0 and st["decode_errors"] == 0
    by_proto = {(k[1], k[5]): v for k, v in collector.agg.items()}
    # NetFlow v5 15000 bytes x sampling 10; sFlow 1000-byte frame x rate 512, booked under the sFlow agent address.
    assert by_proto[("127.0.0.1", 443)][0] == 15000 * 10 + 20000
    assert by_proto[("198.51.100.1", 443)][0] == 1000 * 512
    assert by_proto[("127.0.0.1", 53)][0] == 3000
    exporters = {e["address"]: e for e in st["exporters"]}
    assert exporters["198.51.100.1"]["protocol"] == "sflow5" and exporters["198.51.100.1"]["source_ip"] == "127.0.0.1"
    assert exporters["127.0.0.1"]["packets"] == 3


async def test_invalid_and_malformed_packets_are_counted_not_fatal(collector):
    nf, sf = free_udp_port(), free_udp_port()
    await collector.ensure(cfg(nf, sf))
    flowtest.send("127.0.0.1", nf, b"\x00\x07garbage")            # unknown version -> invalid
    flowtest.send("127.0.0.1", sf, flowtest.netflow_v5())          # NetFlow on the sFlow port -> invalid
    flowtest.send("127.0.0.1", nf, b"\x00\x05\x00\xff" + b"\0" * 20)  # v5 claiming 255 records -> decode error
    flowtest.send("127.0.0.1", nf, flowtest.netflow_v9(include_template=False, template_id=999))  # no template yet
    await settle(collector, 4)
    st = collector.status()
    assert st["invalid_packets"] == 2 and st["decode_errors"] == 1 and st["missing_template"] == 1
    assert st["health"] == "receiving"  # bad datagrams never put a working listener into an error state
    flowtest.send("127.0.0.1", nf, flowtest.netflow_v5())
    await settle(collector, 5)
    assert collector.status()["records_total"] == 1


async def test_allow_list_rejects_unknown_exporters(collector):
    nf, sf = free_udp_port(), free_udp_port()
    await collector.ensure(cfg(nf, sf, allowed_exporters=["10.9.9.0/24"]))
    flowtest.send("127.0.0.1", nf, flowtest.netflow_v5())
    await settle(collector, 1)
    assert collector.rejected_packets == 1 and not collector.agg
    await collector.ensure(cfg(nf, sf, allowed_exporters=["127.0.0.0/8"]))
    flowtest.send("127.0.0.1", nf, flowtest.netflow_v5())
    await settle(collector, 2)
    assert collector.agg


async def test_unassigned_bind_address_explains_errno_99_and_retries(collector):
    # 192.0.2.1 (TEST-NET-1) is not on any interface here: the same failure as binding the host LAN IP in a bridge container.
    await collector.ensure({**cfg(free_udp_port(), free_udp_port()), "bind_address": "192.0.2.1"})
    st = collector.status()
    assert st["health"] == "error"
    assert all(l["state"] == "error" for l in st["listeners"])
    assert "not assigned to any interface" in st["listeners"][1]["error"] and "0.0.0.0" in st["listeners"][1]["error"]
    # Retry is scheduled with back-off; calling ensure again immediately does not hammer bind().
    await collector.ensure({**cfg(0, 1), "bind_address": "192.0.2.1", "netflow_port": st["listeners"][0]["port"], "sflow_port": st["listeners"][1]["port"]})
    assert collector.status()["listeners"][0]["failures"] == 1
    # Fixing the address recovers and clears the error.
    nf, sf = free_udp_port(), free_udp_port()
    await collector.ensure(cfg(nf, sf))
    st = collector.status()
    assert st["health"] == "waiting_for_exporters" and st["last_error"] is None


async def test_failed_listener_rebinds_when_port_frees_up(collector, monkeypatch):
    monkeypatch.setattr(flows, "RETRY_BACKOFF_S", (0,))
    nf, sf = free_udp_port(), free_udp_port()
    blocker = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    blocker.bind(("127.0.0.1", sf))
    try:
        await collector.ensure(cfg(nf, sf))
        st = collector.status()
        assert st["health"] == "error" and "already in use" in st["last_error"]
        netflow = next(l for l in st["listeners"] if l["kind"] == "netflow")
        assert netflow["state"] == "waiting_for_exporters"  # the other listener keeps working
    finally:
        blocker.close()
    await collector.ensure(cfg(nf, sf))
    st = collector.status()
    assert st["health"] == "waiting_for_exporters" and st["last_error"] is None


async def test_config_change_closes_old_sockets_without_duplicates(collector):
    nf1, sf1 = free_udp_port(), free_udp_port()
    await collector.ensure(cfg(nf1, sf1))
    await collector.ensure(cfg(nf1, sf1))  # unchanged config: no rebind
    assert collector.restart_count == 2
    nf2, sf2 = free_udp_port(), free_udp_port()
    await collector.ensure(cfg(nf2, sf2))
    assert collector.restart_count == 4
    assert len(collector.listeners) == 2
    # the old ports are free again, i.e. the old sockets were really closed
    for p in (nf1, sf1):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind(("127.0.0.1", p))
    # a second collector on the same ports fails loudly (no SO_REUSEPORT traffic splitting)
    other = flows.FlowCollector(None)
    try:
        await other.ensure(cfg(nf2, sf2))
        assert other.health() == "error"
    finally:
        await other.stop()


async def test_disable_closes_listeners(collector):
    nf, sf = free_udp_port(), free_udp_port()
    await collector.ensure(cfg(nf, sf))
    await collector.ensure({**cfg(nf, sf), "enabled": False})
    assert collector.health() == "disabled" and not collector.listeners
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", nf))


async def test_same_port_for_both_protocols_is_an_error(collector):
    p = free_udp_port()
    await collector.ensure(cfg(p, p))
    assert collector.health() == "error" and "cannot share" in collector.status()["last_error"]


def test_wildcard_bind_is_default_and_settings_validation():
    from app.services.settings_store import DEFAULTS

    assert DEFAULTS["flows"]["bind_address"] == "0.0.0.0"
    assert DEFAULTS["flows"]["netflow_port"] == 2055 and DEFAULTS["flows"]["sflow_port"] == 6343
    with pytest.raises(ValueError):
        validate_section("flows", {"bind_address": "not-an-ip"})
    with pytest.raises(ValueError):
        validate_section("flows", {"allowed_exporters": ["192.168.1.1/40"]})
    assert validate_section("flows", {"allowed_exporters": ["192.168.1.1", "10.0.0.0/8"]})


def test_explain_bind_error_messages():
    import errno

    assert "Docker bridge" in flows.explain_bind_error(OSError(errno.EADDRNOTAVAIL, "x"), "192.168.1.210", 6343)
    assert "already in use" in flows.explain_bind_error(OSError(errno.EADDRINUSE, "x"), "0.0.0.0", 2055)


async def test_bounded_aggregation(collector, monkeypatch):
    monkeypatch.setattr(flows, "MAX_AGG_KEYS", 1)
    collector.enabled = True
    collector.handle(flowtest.netflow_v5([("10.0.0.1", "10.0.0.2", 1, 100, 1000, 80, 6), ("10.0.0.3", "10.0.0.4", 1, 100, 1000, 80, 6)]), "127.0.0.1", "netflow")
    assert len(collector.agg) == 1 and collector.dropped_records == 1
