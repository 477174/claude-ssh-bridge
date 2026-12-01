"""Root/owner CLI wiring: service install as root, merged root doctor, on/off/panic/status stay in-process (executor authority)."""
from __future__ import annotations

import json

from csb.cli.runtime import is_root_only


class _Ops:
    def __init__(self):
        self.calls = []

    @staticmethod
    def tool_spec():
        return "SPEC"

    async def install_tool(self, run, spec):
        self.calls.append(("tool", spec))
        return "/opt/csb/bin/csb"

    def write_install_meta(self, exe):
        self.calls.append(("meta", exe))

    def write_pointer(self, p):
        self.calls.append(("pointer",))

    run_argv = None


async def _probe():
    return [("mnt_writable", "fail", "writable"), ("unit_exposure", "ok", "fine")]


def test_service_install_as_root_installs_tool_meta_pointer(cli, svc, monkeypatch):
    ops = _Ops()
    svc.root_ops = lambda: ops
    svc.users.exists = lambda n: True
    monkeypatch.setattr("csb.cli.cmd_service.os.geteuid", lambda: 0)
    assert cli("service", "install", "--no-start").exit_code == 0
    assert ops.calls == [("tool", "SPEC"), ("meta", "/opt/csb/bin/csb"), ("pointer",)]
    assert "csb" in svc._sup.units


def test_root_doctor_merges_delegated_and_root_checks(tmp_path, svc, monkeypatch):
    from csb.cli import cmd_doctor, runtime
    from csb.cli.state import State
    seen = {}
    payload = {"ok": False, "data": {"checks": [{"name": "a", "status": "PASS", "detail": ""},
                                                 {"name": "mnt_writable", "status": "PASS", "detail": "skipped (needs root)"}]}}

    class Ops:
        @staticmethod
        async def run_argv(cmd, timeout, env):
            seen["cmd"], seen["env"] = cmd, env
            return 60, "noise\n" + json.dumps(payload) + "\n", ""
    svc.root_ops = lambda: Ops
    svc.root_doctor = lambda cfg: _probe
    monkeypatch.setattr(runtime, "delegation_plan", lambda argv, user: (["setpriv", *argv], {"HOME": "/h"}, "/"))
    out = cmd_doctor._root_doctor(State(injected=svc, config=svc.store_obj.path()), True, False)
    assert seen["cmd"][-3:] == ["--json", "doctor", "--prod"] and seen["env"] == {"HOME": "/h"}
    got = {c.name: (c.status, c.detail) for c in out}
    assert got["mnt_writable"] == ("FAIL", "writable") and got["a"][0] == "PASS" and got["unit_exposure"][0] == "PASS"


def test_root_doctor_degraded_falls_back(svc, monkeypatch):
    from csb.cli import cmd_doctor, runtime
    from csb.cli.state import State
    monkeypatch.setattr(runtime, "delegation_plan", lambda argv, user: None)
    assert cmd_doctor._root_doctor(State(injected=svc), False, False) is None


def test_executor_authority_commands_are_never_delegated():
    """on/off/panic/status need the executor peer uid of the owner/root: delegating to the service user would make `csb on` fail."""
    for cmd in ("on", "off", "panic", "status", "setup", "migrate", "doctor"):
        assert is_root_only([cmd])
    assert is_root_only(["--config", "/etc/csb/config.toml", "on", "--clear-panic"])
    assert is_root_only(["alias", "add", "web-1"]) and is_root_only(["alias", "remove", "web-1"])
    assert not is_root_only(["alias", "list"]) and not is_root_only(["sessions"]) and not is_root_only(["pending"])


def test_target_key_secrets_commands_are_gone(cli):
    for cmd in ("target", "key", "secrets", "consent", "unlock"):
        assert cli(cmd).exit_code == 2
