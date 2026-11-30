from datetime import UTC, datetime

import pytest
from hypothesis import given
from hypothesis import strategies as st

from csb.domain import totp

K = b"12345678901234567890"
RFC = {59: "94287082", 1111111109: "07081804", 1111111111: "14050471", 1234567890: "89005924", 2000000000: "69279037", 20000000000: "65353130"}


@pytest.mark.parametrize("t,full", RFC.items())
def test_rfc6238_vectors(t, full):
    assert totp.hotp(K, t // 30, digits=8) == full
    assert totp.hotp(K, t // 30) == full[-6:]


def at(t): return datetime.fromtimestamp(t, UTC)


def test_match_window():
    code = totp.hotp(K, 59 // 30)  # step 1
    assert totp.match_step(K, code, at(59), 0) == 1
    assert totp.match_step(K, code, at(89), 1) == 1  # step 2, -1
    assert totp.match_step(K, code, at(29), 1) == 1  # step 0, +1
    assert totp.match_step(K, code, at(119), 1) is None  # step 3 > window
    assert totp.match_step(K, code, at(89), 0) is None


@pytest.mark.parametrize("bad", ["", "12345", "1234567", "28728a", "٢٨٧٠٨٢", "287 82", "２８７０８２", "287082\n", " 287082"])
def test_malformed_codes_rejected(bad):
    assert totp.match_step(K, bad, at(59), 1) is None


@given(st.text(max_size=12))
def test_never_matches_garbage_unless_valid(s):
    r = totp.match_step(K, s, at(59), 1)
    assert r is None or (s.isascii() and len(s) == 6)


@given(st.binary(min_size=1, max_size=40))
def test_b32_roundtrip(b):
    assert totp.from_b32(totp.b32(b)) == b
    assert "=" not in totp.b32(b)


def test_secret_160_bit_unique():
    a, b = totp.new_secret(), totp.new_secret()
    assert len(a) == 20 and a != b


def test_otpauth_uri():
    u = totp.otpauth_uri("ABC", "my csb", "h.example.com")
    assert u.startswith("otpauth://totp/my%20csb:h.example.com?secret=ABC&issuer=my%20csb")
    assert "digits=6" in u and "period=30" in u and "algorithm=SHA1" in u
