import pytest
from fastapi import HTTPException

from app.security import decrypt_json, decrypt_secret, encrypt_json, encrypt_secret, hash_password, validate_password_strength, verify_password
from app.services.collectors import _delta
from app.services.snmp import SNMPAuth


def test_encryption_roundtrip_and_ciphertext_differs():
    token = encrypt_secret("my-community")
    assert token != "my-community" and "my-community" not in token
    assert decrypt_secret(token) == "my-community"
    assert decrypt_json(encrypt_json({"password": "x"})) == {"password": "x"}


def test_password_hashing():
    h = hash_password("Correct-Horse-9")
    assert verify_password("Correct-Horse-9", h)
    assert not verify_password("wrong", h)


@pytest.mark.parametrize("pw", ["short1A", "alllowercaseletters", "ALLUPPER123"])
def test_weak_passwords_rejected(pw):
    with pytest.raises(HTTPException):
        validate_password_strength(pw)


def test_snmp_auth_repr_hides_secrets():
    a = SNMPAuth(version="3", username="u", auth_protocol="SHA", auth_key="authsecret1", priv_protocol="AES", priv_key="privsecret1")
    text = repr(a) + str(a)
    assert "authsecret1" not in text and "privsecret1" not in text
    c = SNMPAuth(version="2c", community="topsecretcomm")
    assert "topsecretcomm" not in repr(c)


def test_counter_delta_wrap_and_reset():
    assert _delta(150, 100, 64) == 50
    assert _delta(10, 2**32 - 10, 32) == 20          # 32-bit wrap
    assert _delta(10, 5_000_000, 64) is None         # 64-bit counters do not wrap: reset -> no fake spike
    assert _delta(None, 5, 64) is None
