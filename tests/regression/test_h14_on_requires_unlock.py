"""D1: `csb on` / the daemon never enable the bridge or start the tunnel without a vault, or while it is locked."""
from __future__ import annotations

import pytest

from csb import composition as c
from csb.errors import BridgeLockedError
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
