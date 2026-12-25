import pytest

from app.services.subnetcalc import calculate
from app.services.validation import TargetError


def test_ipv4_24():
    r = calculate("192.168.1.77/24")
    assert r["network_address"] == "192.168.1.0"
    assert r["broadcast_address"] == "192.168.1.255"
    assert r["first_usable"] == "192.168.1.1"
    assert r["last_usable"] == "192.168.1.254"
    assert r["usable_hosts"] == "254"
    assert r["subnet_mask"] == "255.255.255.0"
    assert r["wildcard_mask"] == "0.0.0.255"
    assert r["is_private"] is True
    assert r["ip_class"] == "C"


def test_ipv4_point_to_point_and_host_routes():
    r31 = calculate("10.0.0.0/31")
    assert r31["usable_hosts"] == "2" and r31["broadcast_address"] is None
    assert (r31["first_usable"], r31["last_usable"]) == ("10.0.0.0", "10.0.0.1")
    r32 = calculate("10.0.0.5/32")
    assert r32["usable_hosts"] == "1" and r32["first_usable"] == "10.0.0.5"


def test_ipv4_22():
    r = calculate("10.0.0.17/22")
    assert r["cidr"] == "10.0.0.0/22"
    assert r["total_addresses"] == "1024" and r["usable_hosts"] == "1022"
    assert r["binary_mask"] == "11111111.11111111.11111100.00000000"


def test_ipv6():
    r = calculate("2001:db8::1/64")
    assert r["version"] == 6
    assert r["network_address"] == "2001:db8::"
    assert r["broadcast_address"] is None
    assert r["total_addresses"] == str(2**64)


@pytest.mark.parametrize("bad", ["", "192.168.1.1", "300.1.1.1/24", "10.0.0.0/33", "abc/24"])
def test_invalid(bad):
    with pytest.raises(TargetError):
        calculate(bad)
