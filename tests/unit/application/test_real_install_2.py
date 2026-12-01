"""fix/real-install-2 regressions (D1..D8)."""
from __future__ import annotations

import asyncio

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
