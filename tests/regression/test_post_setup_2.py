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
