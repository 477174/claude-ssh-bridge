"""D1: `csb on` / the daemon never enable the bridge or start the tunnel without a vault, or while it is locked."""
from __future__ import annotations

import pytest
from typer.testing import CliRunner

from csb import composition as c
from csb.cli.main import app as cli_app
from csb.errors import BridgeLockedError
from csb.messages import NO_VAULT_MSG
from tests.unit.application.test_composition import PW, write_cfg


async def test_h14_on_refused_without_vault_and_when_locked(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path / "run"))
    app = c.build(write_cfg(tmp_path), check_perms=False, state_dir=tmp_path / "state")
    with pytest.raises(BridgeLockedError, match="csb secrets encrypt"):
        await app.bridge.enable()
    assert app.state.view().enabled is False
    app.vault.init(PW)  # type: ignore[union-attr]
    app.vault.lock("cli")  # type: ignore[union-attr]
    with pytest.raises(BridgeLockedError, match="locked"):
        await app.bridge.enable()
    assert app.state.view().enabled is False


async def test_h14_tunnel_never_started_while_locked(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path / "run"))
    app = c.build(write_cfg(tmp_path), check_perms=False, state_dir=tmp_path / "state")
    with pytest.raises(BridgeLockedError):
        await app.serve_uc._start_tunnel()


def test_h14_cli_on_without_vault_exits_locked_before_starting_anything(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path / "run"))
    cfg = write_cfg(tmp_path)
    r = CliRunner().invoke(cli_app, ["--config", str(cfg), "on"])
    assert r.exit_code == BridgeLockedError.exit_code, r.output
    assert "csb secrets encrypt" in r.output and NO_VAULT_MSG.split(":")[0] in r.output
