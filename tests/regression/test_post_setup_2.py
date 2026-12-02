"""Real-install findings after the owner's `csb setup`: /run/csb group, sandboxed root-owned config, seal unit flag, doctor EACCES, tunnel in status."""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from csb.adapters import root_checks as rc
from csb.config.generators import executor as exec_gen
from csb.config.loader import check_config_perms, config_hash
from csb.errors import InsecurePermissionsError
from tests.fakes.samples import sample_config


def test_socket_unit_hands_run_dir_to_service_group() -> None:
    cfg = sample_config()
    t = exec_gen.socket_unit(cfg, config_hash(cfg), owner="alice", service_user="csb")
    # systemd creates the dir root:root: the group must be fixed explicitly or the service user cannot stat/create control.sock
    assert "ExecStartPost=/usr/bin/chgrp csb /run/csb" in t and "DirectoryMode=1770" in t


def test_seal_unit_passes_global_yes_before_subcommand(tmp_path: Path) -> None:
    _p, s = rc.render_seal_units(tmp_path, "/bin/csb", tmp_path / "c")
    assert "--yes service harden --seal-only" in s and "--seal-only --yes" not in s


def test_config_owner_overflow_uid_accepted_only_in_unmapped_userns(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from csb.config import loader
    f = tmp_path / "c.toml"
    f.write_text("x")
    f.chmod(0o640)
    monkeypatch.setattr(loader, "root_unmapped", lambda: False)
    with pytest.raises(InsecurePermissionsError):
        check_config_perms(f, owner_uid=os.geteuid() + 1)
    monkeypatch.setattr(loader, "root_unmapped", lambda: True)
    monkeypatch.setattr(loader, "overflow_uid", lambda: os.geteuid())  # file seen as the overflow uid
    check_config_perms(f, owner_uid=0)


def test_install_unit_reapplies_artefacts_so_daemon_does_not_start_on_config_drift(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import types

    from csb.adapters import host_provisioner as hp
    rt = Path(f"/run/user/{os.getuid()}")
    if not rt.is_dir():
        pytest.skip("no user runtime dir")
    p = hp.SystemHostProvisioner.__new__(hp.SystemHostProvisioner)
    cfg = tmp_path / "config.toml"
    p._meta, p._ptr = tmp_path / "install.json", tmp_path / "ptr"  # type: ignore[attr-defined]
    calls: list[str] = []
    monkeypatch.setattr(p, "_root", lambda *_: None, raising=False)
    monkeypatch.setattr(p, "_pw", lambda *_: types.SimpleNamespace(pw_uid=os.getuid(), pw_name="x", pw_dir="/"), raising=False)
    monkeypatch.setattr(p, "_sync", lambda *_a, **_k: (0, "", ""), raising=False)
    monkeypatch.setattr(p, "_as_user", lambda *_a, **_k: (0, "", ""), raising=False)
    monkeypatch.setattr(p, "_apply_artefacts", lambda _pw, c: calls.append(str(c)), raising=False)
    monkeypatch.setattr(hp, "read_install_exe", lambda *_: "/opt/csb/bin/csb")
    monkeypatch.setattr(hp, "read_config_pointer", lambda *_: cfg)
    p.install_unit("x")
    assert calls == [str(cfg)]
