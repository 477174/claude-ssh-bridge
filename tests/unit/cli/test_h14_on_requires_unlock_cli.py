"""D1: `csb on` without a vault refuses before starting the service."""
from __future__ import annotations

from csb.errors import BridgeLockedError


def test_h14_cli_on_without_vault_exits_locked_before_starting_anything(cli, svc):
    class NoVault:
        def exists(self) -> bool:
            return False

    svc.build = lambda *a, **k: _with_vault(svc, NoVault())  # type: ignore[method-assign]
    code, out = cli.js("on")
    assert code == BridgeLockedError.exit_code and "csb secrets encrypt" in str(out)
    assert not svc.ops and svc.store_obj.read_state().get("enabled") is not True and not svc.sup.running


def _with_vault(svc, v):
    from tests.unit.cli.conftest import FakeApp
    a = FakeApp(svc, None)
    a.vault = v
    return a
