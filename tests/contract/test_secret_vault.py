"""SecretVault contract, against the fake and the scrypt+AES-GCM file adapter."""
from __future__ import annotations

import pytest

from csb.adapters.secret_vault import FileSecretVault
from csb.config.schema import VaultCfg
from csb.errors import BridgeLockedError, CsbError, UnlockFailedError, WeakPassphraseError
from csb.ports import SecretVault
from tests.fakes.ports import FakeClock
from tests.fakes.secret_vault import FakeSecretVault

PW = "correct horse battery 42!"
PW2 = "another Strong phrase 77#"


@pytest.fixture(params=["fake", "file"])
def vault(request, tmp_path):
    if request.param == "fake":
        v = FakeSecretVault(PW)
        v.init(PW)
        v.lock("cli")
        return v
    v = FileSecretVault(VaultCfg(scrypt_log2_n=15), FakeClock(), vault_dir=tmp_path / "v")
    v.init(PW)
    v.lock("cli")
    return v


def test_is_port(vault): assert isinstance(vault, SecretVault)
def test_starts_locked_after_lock(vault): assert not vault.unlocked


def test_get_locked_raises(vault):
    with pytest.raises(BridgeLockedError):
        vault.get("totp")
    with pytest.raises(BridgeLockedError):
        vault.put("totp", b"x")


def test_roundtrip(vault):
    vault.unlock(PW)
    vault.put("ssh_key", b"KEY")
    vault.put("ticket/web-1", b"T")
    assert vault.get("ssh_key") == b"KEY"
    vault.lock("off")
    vault.unlock(PW)
    assert vault.get("ticket/web-1") == b"T"


def test_absent_is_csb_error(vault):
    vault.unlock(PW)
    with pytest.raises(CsbError, match="not found"):
        vault.get("totp")


def test_wrong_passphrase(vault):
    with pytest.raises(UnlockFailedError):
        vault.unlock("nope nope nope nope")
    assert not vault.unlocked


def test_lock_idempotent(vault):
    vault.lock("off"); vault.lock("off")
    assert not vault.unlocked


def test_change_passphrase(vault):
    vault.change_passphrase(PW, PW2)
    with pytest.raises(UnlockFailedError):
        vault.unlock(PW)
    vault.unlock(PW2)
    assert vault.unlocked


def test_weak_new_passphrase_rejected(vault):
    with pytest.raises(WeakPassphraseError):
        vault.change_passphrase(PW, "password1234")
