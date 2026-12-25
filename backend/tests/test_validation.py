import pytest

from app.services import oui
from app.services.validation import TargetError, normalize_mac, validate_port, validate_scan_range, validate_target


@pytest.mark.parametrize("raw,expected", [
    ("AA-BB-CC-DD-EE-FF", "aa:bb:cc:dd:ee:ff"), ("aabb.ccdd.eeff", "aa:bb:cc:dd:ee:ff"),
    ("aabbccddeeff", "aa:bb:cc:dd:ee:ff"), ("", None), (None, None),
])
def test_normalize_mac(raw, expected):
    assert normalize_mac(raw) == expected


@pytest.mark.parametrize("raw", ["not-a-mac", "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "aa:bb:cc"])
def test_normalize_mac_rejects_invalid(raw):
    assert normalize_mac(raw) is None


@pytest.mark.parametrize("target", [
    "192.168.1.1; rm -rf /", "$(reboot)", "`id`", "-c 1000 10.0.0.1", "10.0.0.1 && ls", "a" * 300, "host name", "|nc 1.2.3.4",
])
async def test_validate_target_rejects_injection(target):
    with pytest.raises(TargetError):
        await validate_target(target, allow_public=True)


async def test_validate_target_policy():
    assert await validate_target("10.1.2.3", allow_public=False) == ("10.1.2.3", "10.1.2.3")
    with pytest.raises(TargetError):
        await validate_target("8.8.8.8", allow_public=False)
    assert (await validate_target("8.8.8.8", allow_public=True))[1] == "8.8.8.8"


@pytest.mark.parametrize("target", ["0.0.0.0", "224.0.0.1", "255.255.255.255"])
async def test_validate_target_forbidden_addresses(target):
    with pytest.raises(TargetError):
        await validate_target(target, allow_public=True)


def test_scan_range_limits():
    assert str(validate_scan_range("192.168.10.0/24", False, 4096)) == "192.168.10.0/24"
    with pytest.raises(TargetError):
        validate_scan_range("8.8.8.0/24", False, 4096)  # public ranges need explicit opt-in
    with pytest.raises(TargetError):
        validate_scan_range("10.0.0.0/8", False, 4096)  # too large
    with pytest.raises(TargetError):
        validate_scan_range("fd00::/64", False, 4096)


@pytest.mark.parametrize("port", [0, 65536, -1])
def test_port_bounds(port):
    with pytest.raises(TargetError):
        validate_port(port)


def test_oui_locally_administered():
    assert "Locally administered" in (oui.lookup("02:00:00:00:00:01") or "")
    assert oui.lookup(None) is None
