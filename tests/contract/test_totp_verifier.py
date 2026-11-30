"""TotpVerifier contract, run against the fake and the 0600 file adapter."""
from __future__ import annotations

import os
import stat
from datetime import UTC, datetime

import pytest

from csb.adapters.totp_file import TotpFileVerifier
from csb.domain import totp
from csb.errors import ConfigError, InsecurePermissionsError, TotpNotEnrolledError
from csb.ports import TotpVerifier
from tests.fakes.oauth_small import FakeTotpVerifier

NOW = datetime(2026, 1, 1, 12, 0, 7, tzinfo=UTC)


@pytest.fixture(params=["fake", "file"])
def v(request, tmp_path):
    return FakeTotpVerifier() if request.param == "fake" else TotpFileVerifier(tmp_path / "s" / "totp.secret")


def code_for(enr, at=NOW):
    return totp.hotp(totp.from_b32(enr.secret_b32), totp.step_at(at))


def test_is_port(v):
    assert isinstance(v, TotpVerifier)


def test_not_enrolled(v):
    assert not v.enrolled() and not v.confirmed()
    with pytest.raises(TotpNotEnrolledError):
        v.match("123456", NOW, 1)
    with pytest.raises(TotpNotEnrolledError):
        v.show_enrolment()
    with pytest.raises(TotpNotEnrolledError):
        v.mark_confirmed()


def test_lifecycle(v):
    e = v.enrol(label="csb", account="h.example.com")
    assert v.enrolled() and not v.confirmed()
    assert e.otpauth_uri.startswith("otpauth://totp/csb:h.example.com?secret=" + e.secret_b32)
    assert len(totp.from_b32(e.secret_b32)) == 20
    assert v.show_enrolment() == e  # label/account persisted at enrol time
    assert v.match(code_for(e), NOW, 1) == totp.step_at(NOW)  # usable before confirmation (first code)
    v.mark_confirmed()
    assert v.confirmed()
    with pytest.raises(ConfigError):
        v.show_enrolment()


def test_match_rules(v):
    e = v.enrol(label="csb", account="a")
    good = code_for(e)
    assert v.match(good, NOW, 0) == totp.step_at(NOW)
    for bad in ("", "12345", "1234567", "abcdef", "٠٠٠٠٠٠"):
        assert v.match(bad, NOW, 1) is None
    far = datetime(2026, 1, 1, 12, 5, tzinfo=UTC)
    assert v.match(good, far, 1) is None


def test_reenrol_replaces_and_unconfirms(v):
    a = v.enrol(label="csb", account="a")
    v.mark_confirmed()
    b = v.enrol(label="csb", account="a")
    assert a.secret_b32 != b.secret_b32 and not v.confirmed()
    assert v.match(code_for(a), NOW, 1) is None or code_for(a) == code_for(b)


# ---- file adapter specifics ----
@pytest.fixture
def f(tmp_path):
    p = tmp_path / "d" / "totp.secret"
    return TotpFileVerifier(p), p


def test_file_0600_and_no_tmp_left(f):
    v, p = f
    v.enrol(label="csb", account="a")
    v.mark_confirmed()
    assert stat.S_IMODE(p.stat().st_mode) == 0o600
    assert [x.name for x in p.parent.iterdir()] == ["totp.secret"]


def test_file_survives_new_instance(f):
    v, p = f
    e = v.enrol(label="L", account="acc")
    w = TotpFileVerifier(p)
    assert w.enrolled() and w.show_enrolment().otpauth_uri == e.otpauth_uri
    w.mark_confirmed()
    assert TotpFileVerifier(p).confirmed()


@pytest.mark.parametrize("mode", [0o644, 0o640, 0o604, 0o660])
def test_file_insecure_perms_rejected(f, mode):
    v, p = f
    v.enrol(label="csb", account="a")
    os.chmod(p, mode)
    for call in (v.enrolled, v.confirmed, lambda: v.match("123456", NOW, 1), v.show_enrolment, v.mark_confirmed):
        with pytest.raises(InsecurePermissionsError):
            call()


@pytest.mark.parametrize("body", [b"", b"not json", b"[]", b'{"v":1}', b'{"secret_b32":"!!!","confirmed":false}', b'{"secret_b32":"AAAA","confirmed":"yes"}'])
def test_file_corrupt_rejected(f, body):
    v, p = f
    p.parent.mkdir(parents=True)
    p.write_bytes(body)
    p.chmod(0o600)
    with pytest.raises(ConfigError):
        v.enrolled()


def test_file_symlink_refused(f, tmp_path):
    v, p = f
    v.enrol(label="csb", account="a")
    link = tmp_path / "link"
    link.symlink_to(p)
    with pytest.raises(OSError):
        TotpFileVerifier(link).enrolled()


def test_file_secret_not_in_error(f):
    v, p = f
    e = v.enrol(label="csb", account="a")
    os.chmod(p, 0o644)
    with pytest.raises(InsecurePermissionsError) as ei:
        v.enrolled()
    assert e.secret_b32 not in str(ei.value) and e.secret_b32 not in repr(ei.value.details)
