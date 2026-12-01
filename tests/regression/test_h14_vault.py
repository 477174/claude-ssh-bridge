"""H14 regression: vault crypto, migration, passphrase policy, doctor probe."""
from __future__ import annotations

import asyncio
import json
import os

import pytest

from csb.adapters import passphrase as pp
from csb.adapters.secret_vault import FileSecretVault
from csb.adapters.vault_probe import build_vault_probe
from csb.config.schema import VaultCfg
from csb.errors import BridgeLockedError, CsbError, UnlockFailedError, WeakPassphraseError
from csb.events import BridgeLocked, BridgeUnlocked
from tests.fakes.ports import FakeClock

PW = "correct horse battery 42!"
CANARY = b"CANARY-SECRET-0123456789"


def mk(tmp_path, **kw):
    ev = []
    v = FileSecretVault(VaultCfg(scrypt_log2_n=15), FakeClock(), vault_dir=tmp_path / "vault", emit=ev.append, **kw)
    return v, ev


@pytest.fixture
def v(tmp_path):
    v, _ = mk(tmp_path)
    v.init(PW)
    return v


def test_h14_vault_roundtrip(tmp_path, v):
    v.put("ssh_key", CANARY)
    v.lock("off")
    v2, _ = mk(tmp_path)
    v2.unlock(PW)
    assert v2.get("ssh_key") == CANARY


def test_h14_wrong_passphrase_same_error(tmp_path, v):
    v.lock("off")
    msgs = set()
    for bad in ("wrong wrong wrong 1", ""):
        with pytest.raises(UnlockFailedError) as e:
            v.unlock(bad)
        msgs.add(str(e.value))
    (tmp_path / "vault" / "vault.json").write_text("garbage")
    with pytest.raises(UnlockFailedError) as e:
        v.unlock(PW)
    msgs.add(str(e.value))
    assert len(msgs) == 1


def test_h14_gcm_tamper_detected(tmp_path, v):
    v.put("totp", CANARY)
    v.lock("off")
    f = tmp_path / "vault" / "totp.enc"
    b = bytearray(f.read_bytes()); b[-1] ^= 1; f.write_bytes(bytes(b))
    v.unlock(PW)
    with pytest.raises(CsbError, match="tampered"):
        v.get("totp")


def test_h14_aad_swap_rejected(tmp_path, v):
    v.put("totp", CANARY)
    v.put("ssh_key", b"other")
    v.lock("off")
    d = tmp_path / "vault"
    (d / "totp.enc").replace(d / "swap.enc")
    (d / "ssh_key.enc").replace(d / "totp.enc")
    (d / "swap.enc").replace(d / "ssh_key.enc")
    v.unlock(PW)
    for n in ("totp", "ssh_key"):
        with pytest.raises(CsbError):
            v.get(n)


def test_h14_kdf_params_read_from_file(tmp_path):
    v1 = FileSecretVault(VaultCfg(scrypt_log2_n=15), FakeClock(), vault_dir=tmp_path / "v")
    v1.init(PW)
    v1.put("totp", CANARY)
    v1.lock("off")
    h = json.loads((tmp_path / "v" / "vault.json").read_text())
    assert h["log2_n"] == 15 and h["r"] == 8 and h["p"] == 1 and len(h["salt"]) == 32 and len(h["nonce"]) == 24
    v2 = FileSecretVault(VaultCfg(scrypt_log2_n=16), FakeClock(), vault_dir=tmp_path / "v")  # config raised later
    v2.unlock(PW)
    assert v2.get("totp") == CANARY
    assert json.loads((tmp_path / "v" / "vault.json").read_text())["log2_n"] == 16  # re-wrapped
    v2.lock("off")
    v2.unlock(PW)


def test_h14_change_passphrase_rewrap(tmp_path, v):
    v.put("totp", CANARY)
    before = (tmp_path / "vault" / "totp.enc").read_bytes()
    v.lock("off")
    v.change_passphrase(PW, "another Strong phrase 77#")
    assert (tmp_path / "vault" / "totp.enc").read_bytes() == before  # secrets untouched
    with pytest.raises(UnlockFailedError):
        v.unlock(PW)
    v.unlock("another Strong phrase 77#")
    assert v.get("totp") == CANARY


@pytest.mark.parametrize("weak", ["short1!A", "password1234", "aaaaaaaaaaaaaaaa", "abcdefghijkl", "123456789012", "qwertyqwerty"])
def test_h14_weak_passphrase_rejected(tmp_path, weak):
    v, _ = mk(tmp_path)
    with pytest.raises(WeakPassphraseError):
        v.init(weak)
    assert not (tmp_path / "vault" / "vault.json").exists()
    pp.check_strength(PW)  # control: good one passes


def test_h14_no_plaintext_on_disk_after_init(tmp_path, v):
    v.put("ssh_key", CANARY)
    v.put("ticket/web", CANARY + b"T")
    v.put("totp", CANARY + b"O")
    v.put("tunnel_credential", CANARY + b"C")
    for f in tmp_path.rglob("*"):
        if f.is_file():
            data = f.read_bytes()
            assert CANARY not in data and PW.encode() not in data
            assert (os.stat(f).st_mode & 0o777) == 0o600
    assert (os.stat(tmp_path / "vault").st_mode & 0o777) == 0o700


def test_h14_migrate_encrypts_and_deletes_plaintext(tmp_path):
    key, tot = tmp_path / "id", tmp_path / "totp.secret"
    key.write_bytes(CANARY + b"K"); tot.write_bytes(CANARY + b"T")
    v, _ = mk(tmp_path, plaintext_paths={"ssh_key": str(key), "totp": str(tot)})
    v.init(PW)
    assert v.plaintext_leftovers() == ["ssh_key", "totp"]
    assert v.migrate_plaintext({"ssh_key": str(key), "totp": str(tot)}) == ["ssh_key", "totp"]
    assert not key.exists() and not tot.exists() and v.plaintext_leftovers() == []
    assert v.get("ssh_key") == CANARY + b"K"
    for f in (tmp_path / "vault").rglob("*"):
        if f.is_file():
            assert CANARY not in f.read_bytes()


def test_h14_migrate_verifies_before_delete(tmp_path, monkeypatch):
    key = tmp_path / "id"
    key.write_bytes(CANARY)
    v, _ = mk(tmp_path)
    v.init(PW)
    monkeypatch.setattr(FileSecretVault, "_decrypt", lambda self, n, d: b"corrupt")
    with pytest.raises(CsbError, match="verification failed"):
        v.migrate_plaintext({"ssh_key": str(key)})
    assert key.read_bytes() == CANARY  # plaintext kept


def test_h14_boot_is_locked(tmp_path, v):
    v.put("totp", CANARY)
    v.lock("stop")
    fresh, _ = mk(tmp_path)
    assert not fresh.unlocked
    with pytest.raises(BridgeLockedError):
        fresh.get("totp")


def test_h14_lock_wipes_memory_and_emits(tmp_path):
    v, ev = mk(tmp_path)
    v.init(PW)
    v.put("totp", CANARY)
    buf = v._secrets["totp"]
    v.lock("idle")
    assert bytes(buf) == b"\0" * len(CANARY) and not v.unlocked and v._secrets == {}
    v.lock("idle")
    assert [type(e) for e in ev] == [BridgeLocked]  # idempotent: one event
    v.unlock(PW)
    assert isinstance(ev[-1], BridgeUnlocked)
    assert all(CANARY.decode() not in repr(e) and PW not in repr(e) for e in ev)


def test_h14_doctor_plaintext_fails(tmp_path):
    key = tmp_path / "id"
    key.write_bytes(b"x")
    v, _ = mk(tmp_path, plaintext_paths={"ssh_key": str(key)})
    v.init(PW)
    res = {n: (s, d) for n, s, d in asyncio.run(build_vault_probe(v, 15)())}
    assert res["vault_plaintext_secret"][0] == "fail" and "ssh_key" in res["vault_plaintext_secret"][1]
    assert res["vault_perms"][0] == "ok" and res["vault_kdf_weak"][0] == "ok"
    os.chmod(tmp_path / "vault", 0o755)
    assert {n: s for n, s, _ in asyncio.run(build_vault_probe(v, 17)())}["vault_perms"] == "fail"
    assert {n: s for n, s, _ in asyncio.run(build_vault_probe(v, 17)())}["vault_kdf_weak"] == "warn"
    key.unlink()
    assert {n: s for n, s, _ in asyncio.run(build_vault_probe(v, 15)())}["vault_plaintext_secret"] == "ok"


def test_h14_passphrase_tty_only(monkeypatch):
    called = []
    monkeypatch.setattr(pp.getpass, "getpass", lambda *a, **k: called.append(a) or "x")
    monkeypatch.setattr(pp.os, "open", lambda *a, **k: (_ for _ in ()).throw(OSError("no tty")))
    with pytest.raises(CsbError, match="terminal"):
        pp.prompt_unlock()
    assert called == []  # never fell back to stdin/env/args
    import inspect
    src = inspect.getsource(pp)
    assert "environ" not in src and "argv" not in src and "sys.stdin" not in src
