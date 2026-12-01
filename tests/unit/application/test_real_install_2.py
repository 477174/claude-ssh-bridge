"""fix/real-install-2 regressions (D1..D8)."""
from __future__ import annotations

import asyncio

import pytest

from csb import composition as c
from csb.application.doctor import run_doctor
from csb.cli.cmd_doctor import build_env
from tests.unit.application.test_composition import write_cfg


def test_d5_doctor_runs_vault_probe_and_fails_plaintext(tmp_path):
    key = tmp_path / "ssh" / "id_ed25519"  # the real layout: cfg.ssh.key_path
    key.parent.mkdir(parents=True)
    key.write_text("PLAINTEXT-KEY")
    app = c.build(write_cfg(tmp_path), check_perms=False, state_dir=tmp_path / "state")
    st = type("St", (), {"store": app.store, "rt": type("Rt", (), {
        "jwks_status": lambda s, cfg: None, "jwt_selftest": lambda s, cfg: None, "egress_ip": lambda s, a, n: None,
        "http_status": None, "control_socket_path": lambda s, d: d / "x", "oauth_doctor": lambda s, a: None})()})()
    env = build_env(st, app, False)
    assert env.extra
    checks = {x.name: x for x in asyncio.run(run_doctor(env))}
    assert checks["vault_plaintext_secret"].status == "FAIL"


def _vault(tmp_path, **kw):
    from csb.adapters.secret_vault import FileSecretVault
    from csb.config.schema import VaultCfg
    from tests.fakes.ports import FakeClock
    v = FileSecretVault(VaultCfg(scrypt_log2_n=15), FakeClock(), vault_dir=tmp_path / "vault", **kw)
    v.init("correct horse battery 42!")
    return v


def test_d6_encrypt_discards_plaintext_totp_and_doctor_warns(tmp_path):
    from csb.adapters.vault_probe import build_vault_probe
    totp, key = tmp_path / "totp.secret", tmp_path / "id"
    totp.write_text('{"secret_b32":"AAAA","confirmed":true}')
    key.write_text("K")
    paths = {"totp": str(totp), "ssh_key": str(key)}
    v = _vault(tmp_path, plaintext_paths=paths)
    res = {n: s for n, s, _ in asyncio.run(build_vault_probe(v, 15)())}
    assert res["totp_predates_vault"] == "warn" and res["vault_plaintext_secret"] == "fail"
    assert v.migrate_plaintext(dict(paths), discard=("totp",)) == ["ssh_key"]
    assert not totp.exists() and not key.exists()
    assert v.get("ssh_key") == b"K"
    from csb.errors import CsbError
    with pytest.raises(CsbError):
        v.get("totp")  # never carried into the vault
    assert "totp_predates_vault" not in {n for n, _, _ in asyncio.run(build_vault_probe(v, 15)())}
