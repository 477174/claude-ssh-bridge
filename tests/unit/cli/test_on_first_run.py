"""`csb on` with no vault: on a TTY it creates the vault (same use case as `secrets encrypt`), unlocks with that passphrase and offers TOTP enrolment."""
from __future__ import annotations

from typing import Any

import pytest

from csb.cli import cmd_bridge
from csb.errors import BridgeLockedError
from tests.fakes.secret_vault import FakeSecretVault
from tests.unit.cli.conftest import FakeApp

PW = "correct horse battery 42!"


class _Vault(FakeSecretVault):
    made = False

    def exists(self) -> bool:
        return self.made

    def init(self, passphrase: str) -> None:
        super().init(passphrase)
        self.made = True

    def migrate_plaintext(self, paths: Any, *, discard: Any = ()) -> list[str]:
        self.migrated = (dict(paths), tuple(discard))
        return ["ssh_key"]


class _Pass:
    def __init__(self) -> None:
        self.calls = 0

    def prompt_new(self) -> str:
        self.calls += 1
        return PW

    def prompt_unlock(self) -> str:
        raise AssertionError("no second prompt")


@pytest.fixture
def wired(svc, monkeypatch):
    v, p = _Vault(), _Pass()
    c = svc.store_obj.load()
    svc.store_obj.save(c.model_copy(update={"auth": c.auth.model_copy(update={"provider": "builtin"})}))

    def build(*a, **k):
        app = FakeApp(svc, None)
        app.vault, app.passphrase, app.plaintext_secret_paths = v, p, {"ssh_key": "/x", "totp": "/nonexistent"}
        return app
    svc.build = build
    base = svc.run_op

    async def run_op(app_, op, args=None):
        r = await base(app_, op, args)
        return {**r, "auth": {"provider": "builtin", "totp_confirmed": False}} if op == "status" else r
    svc.run_op = run_op
    monkeypatch.setattr(cmd_bridge, "_is_tty", lambda: True)
    return v, p


def test_first_on_creates_vault_unlocks_with_same_passphrase(cli, svc, wired):
    v, p = wired
    r = cli("on", input="n\n")
    assert r.exit_code == 0, r.output
    assert v.exists() and p.calls == 1 and v.migrated[1] == ("totp",)
    assert svc.unlocks == [PW] and svc.store_obj.read_state().get("enabled") is True
    assert "csb auth totp enroll" in r.output and "no recovery" in r.output


def test_enrol_offer_accepted_runs_enrolment(cli, svc, wired, monkeypatch):
    calls: list[Any] = []
    monkeypatch.setattr(cmd_bridge, "enrol_flow", lambda st, **k: calls.append(k) or {"confirmed": True})
    r = cli("on", input="\n")  # default yes
    assert r.exit_code == 0 and calls == [{"reset": False, "code": None, "show_secret": False}]
    assert "TOTP enrolment confirmed" in r.output


def test_enrol_offer_declined_prints_next_step(cli, svc, wired, monkeypatch):
    monkeypatch.setattr(cmd_bridge, "enrol_flow", lambda *a, **k: pytest.fail("declined"))
    r = cli("on", input="n\n")
    assert "now run `csb auth totp enroll`" in r.output


def test_non_tty_or_json_without_vault_refuses(cli, svc, wired, monkeypatch):
    v, _ = wired
    monkeypatch.setattr(cmd_bridge, "_is_tty", lambda: False)
    r = cli("on")
    assert r.exit_code == BridgeLockedError.exit_code and "csb secrets encrypt" in r.output and not v.made
    monkeypatch.setattr(cmd_bridge, "_is_tty", lambda: True)
    code, _ = cli.js("on")
    assert code == BridgeLockedError.exit_code and not v.made
