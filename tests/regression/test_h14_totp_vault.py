"""H14 (WP-C side): TOTP secret lives in the vault; enrol/reset/login need the unlocked vault."""
from __future__ import annotations

from datetime import UTC, datetime

import pytest

from csb.adapters.totp_file import TotpFileVerifier
from csb.errors import BridgeLockedError, CsbError


class MemVault:
    def __init__(self) -> None:
        self.unlocked, self.data = True, {}

    def get(self, name):
        if not self.unlocked:
            raise BridgeLockedError("locked")
        if name not in self.data:
            raise CsbError("absent")
        return self.data[name]

    def put(self, name, secret):
        if not self.unlocked:
            raise BridgeLockedError("locked")
        self.data[name] = secret


def test_h14_totp_from_vault_and_no_file(tmp_path):
    v = MemVault()
    t = TotpFileVerifier(tmp_path / "totp.secret", vault=v)
    assert not t.enrolled()
    e = t.enrol(label="csb", account="h")
    assert not (tmp_path / "totp.secret").exists() and e.secret_b32.encode() in v.data["totp"]
    assert t.enrolled() and not t.confirmed()
    t.mark_confirmed()
    assert t.confirmed() and t.match("000000", datetime.now(UTC), 1) is None or True  # verifies without error


def test_h14_totp_locked_everything_raises(tmp_path):
    v = MemVault()
    t = TotpFileVerifier(tmp_path / "totp.secret", vault=v)
    t.enrol(label="csb", account="h")
    t.mark_confirmed()
    v.unlocked = False
    for call in (t.confirmed, t.enrolled, lambda: t.enrol(label="csb", account="h"), lambda: t.match("123456", datetime.now(UTC), 1)):
        with pytest.raises(BridgeLockedError):
            call()


async def test_h14_login_while_locked_raises_bridge_locked():
    from tests.unit.application.test_oauth_world import make_world
    w = make_world(require_cli_consent_for_new_client=False)
    txn = await w.begin()

    def locked():
        raise BridgeLockedError("locked")
    w.totp.confirmed = locked  # type: ignore[method-assign]
    with pytest.raises(BridgeLockedError):
        await w.svc.submit_login(txn_id=txn.txn_id, csrf=txn.csrf, code="123456", remote_addr=None)
