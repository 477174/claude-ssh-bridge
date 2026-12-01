"""fix/real-install-2 CLI regressions (D1 service install as root, D3 root doctor)."""
from __future__ import annotations

import json

from tests.unit.application.test_real_install_2 import _Ops, _probe


def test_d1_service_install_as_root_installs_tool_meta_pointer(cli, svc, monkeypatch):
    ops = _Ops()
    svc.root_ops = lambda: ops
    svc.users.exists = lambda n: True
    monkeypatch.setattr("csb.cli.cmd_service.os.geteuid", lambda: 0)
    assert cli("service", "install", "--no-start").exit_code == 0
    assert ops.calls == [("tool", "SPEC"), ("meta", "/opt/csb/bin/csb"), ("pointer",)]
    assert "csb" in svc._sup.units


def test_d3_root_doctor_merges_delegated_and_root_checks(tmp_path, svc, monkeypatch):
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


def test_d3_root_doctor_degraded_falls_back(svc, monkeypatch):
    from csb.cli import cmd_doctor, runtime
    from csb.cli.state import State
    monkeypatch.setattr(runtime, "delegation_plan", lambda argv, user: None)
    assert cmd_doctor._root_doctor(State(injected=svc), False, False) is None




def test_d4_root_target_install_uses_root_targets_not_the_app(cli, svc, monkeypatch):
    from tests.fakes.ports import FakeTargetInstaller
    from tests.unit.application.test_real_install_2 import KeySource, _admin
    inst, ks, seen = FakeTargetInstaller(), KeySource(), []
    svc.root_targets = lambda cfg_path, confirm: (seen.append(confirm), _admin(inst, ks))[1]
    monkeypatch.setattr("csb.cli.cmd_target.os.geteuid", lambda: 0)
    svc.build = lambda *a, **k: (_ for _ in ()).throw(AssertionError("root must not build the App"))
    assert cli("target", "install", "web-1", "--yes").exit_code == 0
    assert seen and ks.calls == [("new", "web-1"), ("commit", "web-1")] and inst.ticket_keys["web-1"] == "ab" * 32
    assert cli("target", "rotate-ticket-key", "web-1", "--yes").exit_code == 0
    assert [c for c in ks.calls if c[0] == "commit"] == [("commit", "web-1")] * 2


def test_d4_root_only_target_commands():
    from csb.cli.runtime import is_root_only
    for sub in ("install", "uninstall", "rotate-ticket-key", "plan", "status", "prune-backups"):
        assert is_root_only(["target", sub, "web-1"])
