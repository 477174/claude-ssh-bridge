"""Post-install regressions: doctor probe vs REAL OAuthServiceImpl, socket path, root vs service-user-owned key."""
import os
import pwd

import pytest

from csb import composition as c
from csb.config import loader
from csb.config.schema import AuthCfg
from csb.errors import InsecurePermissionsError
from tests.unit.application.test_composition import write_cfg


async def test_lockout_probe_runs_against_real_service(tmp_path):
    app = c.build(write_cfg(tmp_path, auth=AuthCfg(provider="builtin")), check_perms=False, state_dir=tmp_path / "state")
    probe = c.oauth_doctor_probe(app)
    assert probe is not None and probe.lockout_problems is not None
    assert await probe.lockout_problems() == []
    assert await probe.stale_session_problems() == []


def test_control_socket_path_ignores_xdg_runtime_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path / "rt"))
    assert c.control_socket_path(tmp_path / "s") == tmp_path / "s" / "run" / "control.sock"


def _key_cfg(tmp_path, uid, monkeypatch, euid):
    key = tmp_path / "k"
    key.write_text("x")
    key.chmod(0o600)
    cfg = write_cfg(tmp_path)
    cfg_obj = loader.parse_config(cfg.read_text())
    cfg_obj = cfg_obj.model_copy(update={"ssh": cfg_obj.ssh.model_copy(update={"key_path": str(key)}),
                                         "server": cfg_obj.server.model_copy(update={"service_user": "svc"})})
    monkeypatch.setattr(os, "stat", lambda p, *a, **k: type("S", (), {"st_uid": uid, "st_mode": 0o100600})())
    monkeypatch.setattr(os, "geteuid", lambda: euid)
    monkeypatch.setattr(loader, "_mode", lambda p: 0o600)
    monkeypatch.setattr(loader.pwd, "getpwnam", lambda n: pwd.struct_passwd(("svc", "x", 997, 997, "", "/h", "/s")))
    return cfg_obj


def test_root_accepts_service_owned_key(tmp_path, monkeypatch):
    loader.check_secret_perms(_key_cfg(tmp_path, 997, monkeypatch, 0))


def test_root_rejects_other_owned_key(tmp_path, monkeypatch):
    with pytest.raises(InsecurePermissionsError):
        loader.check_secret_perms(_key_cfg(tmp_path, 1234, monkeypatch, 0))


def test_non_root_still_rejects_foreign_key(tmp_path, monkeypatch):
    with pytest.raises(InsecurePermissionsError):
        loader.check_secret_perms(_key_cfg(tmp_path, 997, monkeypatch, 1000))


def test_doctor_egress_fail_suggests_refresh_source(tmp_path):
    import asyncio

    from csb.application.doctor import run_doctor
    from tests.unit.cli.test_doctor import _env
    e = _env(tmp_path)
    async def ip(_a):
        return "203.0.113.9"
    e.egress_ip = ip
    msgs = [c.detail for c in asyncio.run(run_doctor(e)) if c.name.startswith("egress.") and c.status == "FAIL" and "not in" in c.detail]
    assert msgs and all("csb target refresh-source" in m for m in msgs)


def test_save_preserves_mode_and_owner_of_existing_config(tmp_path):
    from csb.config.store import atomic_write
    p = tmp_path / "c.toml"
    p.write_text("a")
    p.chmod(0o640)
    if os.geteuid() == 0:
        os.chown(p, 0, 997)
    atomic_write(p, "b", 0o600, preserve=True)
    st = os.stat(p)
    assert p.read_text() == "b" and st.st_mode & 0o777 == 0o640 and (os.geteuid() != 0 or st.st_gid == 997)
