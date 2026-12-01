"""D2 (simple model): no vault. The TOTP seed is a 0600 file owned by the service user in its state dir; loose perms are refused,
symlinks are refused, the seed never appears in errors."""
from __future__ import annotations

import os
import stat
from datetime import UTC, datetime

import pytest

from csb.adapters.totp_file import TotpFileVerifier
from csb.domain import totp
from csb.errors import InsecurePermissionsError


def test_d2_enrol_writes_0600_in_state_dir(tmp_path):
    p = tmp_path / "state" / "totp.secret"
    v = TotpFileVerifier(p)
    v.enrol(label="csb", account="h")
    assert stat.S_IMODE(p.stat().st_mode) == 0o600 and not list(p.parent.glob(".*.tmp"))
    v.mark_confirmed()
    assert v.confirmed()


def test_d2_loose_permissions_refused_without_leaking_seed(tmp_path):
    p = tmp_path / "totp.secret"
    v = TotpFileVerifier(p)
    e = v.enrol(label="csb", account="h")
    os.chmod(p, 0o644)
    with pytest.raises(InsecurePermissionsError) as ei:
        v.match("000000", datetime.now(UTC), 1)
    assert e.secret_b32 not in str(ei.value) and e.secret_b32 not in repr(ei.value.__dict__)


def test_d2_symlink_refused(tmp_path):
    real = tmp_path / "real"
    TotpFileVerifier(real).enrol(label="csb", account="h")
    link = tmp_path / "totp.secret"
    link.symlink_to(real)
    with pytest.raises(OSError):
        TotpFileVerifier(link).confirmed()


def test_d2_match_uses_file_secret(tmp_path):
    v = TotpFileVerifier(tmp_path / "totp.secret")
    e = v.enrol(label="csb", account="h")
    now = datetime.now(UTC)
    assert v.match(totp.hotp(totp.from_b32(e.secret_b32), totp.step_at(now)), now, 1) == totp.step_at(now)
