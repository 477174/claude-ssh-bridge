from __future__ import annotations

import asyncio
import json

import pytest

from csb.application.doctor import Check, DoctorEnv, run_doctor, summarize
from csb.errors import HostKeyMismatchError, SshError
from tests.fakes.executor import FakeExecutor
from tests.fakes.ports import FakeAuditSink, FakeProcessSupervisor, FakeTunnelController
from tests.fakes.samples import sample_config


async def _async(v):
    return v


def _env(tmp_path, **over):
    cfg = over.pop("cfg", None) or sample_config()
    ex = over.pop("ex", None) or FakeExecutor(tuple(cfg.aliases), on=False)
    base = {
        "cfg": cfg, "state": {"enabled": False}, "executor": ex, "executor_control": ex, "tunnel": FakeTunnelController(),
        "audit": FakeAuditSink(), "service_status": lambda: FakeProcessSupervisor(tmp_path).status("csb"),
        "which": lambda b: "/usr/bin/" + b, "jwks_status": lambda: _async("ok"), "jwt_selftest": lambda: _async("ok"),
        "http_status": lambda u: _async(401), "perm_problems": list, "drift": list, "secret_problems": list,
        "executor_env_problems": list, "path_exists": lambda p: True, "socket_present": lambda: True,
        "public_url": "https://csb.example.com/mcp"}
    base.update(over)
    return DoctorEnv(**base)


def _by(checks):
    return {c.name: c for c in checks}


def _run(env):
    return _by(asyncio.run(run_doctor(env)))


def test_executor_off_and_bridge_off_is_pass_and_probes_are_skipped_as_warn(tmp_path):
    c = _run(_env(tmp_path))
    assert c["executor.socket"].status == "PASS" and c["executor.state"].status == "PASS" and c["executor.aliases"].status == "PASS"
    assert c["ssh.web-1"].status == "WARN" and "csb on" in c["ssh.web-1"].detail
    assert c["executor.owner"].status == "PASS" and c["service.state"].status == "WARN"
    assert not any(n.startswith("egress.") or n == "config.host_keys" for n in c)


def test_probe_goes_through_executor_when_on(tmp_path):
    ex = FakeExecutor(("web-1", "prod-db"), on=True)
    c = _run(_env(tmp_path, ex=ex, state={"enabled": True}))
    assert c["ssh.web-1"].status == "PASS" and c["ssh.prod-db"].status == "PASS" and c["executor.state"].status == "PASS"


def test_bridge_enabled_but_executor_off_is_fail(tmp_path):
    assert _run(_env(tmp_path, state={"enabled": True}))["executor.state"].status == "FAIL"


def test_executor_on_while_bridge_off_warns(tmp_path):
    ex = FakeExecutor(("web-1", "prod-db"), on=True)
    assert _run(_env(tmp_path, ex=ex))["executor.state"].status == "WARN"


def test_executor_unreachable_fails_with_hint(tmp_path):
    ex = FakeExecutor(("web-1", "prod-db"))
    ex.down = True
    c = _run(_env(tmp_path, ex=ex))
    assert c["executor.socket"].status == "FAIL" and "csb-executor.socket" in c["executor.socket"].detail
    assert c["ssh.web-1"].status == "FAIL" and "executor_unavailable" in c["ssh.web-1"].detail


def test_allowlist_mismatch(tmp_path):
    ex = FakeExecutor(("web-1",), on=False)
    assert _run(_env(tmp_path, ex=ex))["executor.aliases"].status == "FAIL"
    ex = FakeExecutor(("web-1", "prod-db", "extra"), on=False)
    assert _run(_env(tmp_path, ex=ex))["executor.aliases"].status == "WARN"


def test_owner_missing_fails(tmp_path):
    cfg = sample_config(executor={"owner": ""})
    assert _run(_env(tmp_path, cfg=cfg))["executor.owner"].status == "FAIL"


def test_unknown_host_key_and_agent_hint(tmp_path):
    ex = FakeExecutor(("web-1", "prod-db"), on=True)

    async def bad_key(alias):
        raise HostKeyMismatchError(alias)
    ex.probe = bad_key
    c = _run(_env(tmp_path, ex=ex))
    assert c["ssh.web-1"].status == "FAIL" and "ssh web-1" in c["ssh.web-1"].detail  # Q5: fail with an `ssh <alias>` hint

    async def batch(alias):
        raise SshError("Permission denied (publickey)")
    ex.probe = batch
    c = _run(_env(tmp_path, ex=ex))
    assert "executor.ssh_auth_sock" in c["ssh.web-1"].detail  # Q2: FAIL + agent hint, never prompt


def test_env_and_secret_problems_fail(tmp_path):
    c = _run(_env(tmp_path, executor_env_problems=lambda: ["~alice/.ssh missing"], secret_problems=lambda: ["totp.secret mode 0644"],
                  perm_problems=lambda: ["config not owned by root"]))
    assert c["executor.environment"].status == "FAIL" and c["config.secrets"].status == "FAIL" and c["config.perms"].status == "FAIL"


def test_tamper_and_jwt(tmp_path):
    env = _env(tmp_path)

    async def boom():
        raise RuntimeError("bad sig")
    env.jwt_selftest = boom
    asyncio.run(env.audit.append("X", {}))
    env.audit.tamper()
    c = _by(asyncio.run(run_doctor(env)))
    assert c["auth.jwt_selftest"].status == "FAIL" and c["audit.chain"].status == "FAIL"


def test_cloudflare_checks_only_for_cloudflare(tmp_path):
    cfg = sample_config()
    assert "tunnel.cloudflared" not in _run(_env(tmp_path, cfg=cfg))
    cf = cfg.model_copy(update={"tunnel": cfg.tunnel.model_copy(update={"provider": "cloudflare", "name": "t", "credentials_file": "tunnel-credentials.json"})})
    c = _run(_env(tmp_path, cfg=cf, which=lambda b: None, path_exists=lambda p: False))
    assert c["tunnel.cloudflared"].status == "FAIL" and c["tunnel.credentials"].status == "FAIL"
    assert _run(_env(tmp_path, cfg=cf))["tunnel.credentials"].status == "PASS"


def test_prod_public_200_fails(tmp_path):
    cf = sample_config()
    cf = cf.model_copy(update={"tunnel": cf.tunnel.model_copy(update={"provider": "cloudflare", "name": "t"})})
    assert _run(_env(tmp_path, cfg=cf, prod=True, http_status=lambda u: _async(200)))["public.unauthenticated"].status == "FAIL"
    assert _run(_env(tmp_path, cfg=cf, prod=True))["public.unauthenticated"].status == "PASS"


def test_summary_strict():
    assert summarize([Check("a", "WARN")], strict=False)["ok"] and not summarize([Check("a", "WARN")], strict=True)["ok"]
    assert not summarize([Check("a", "FAIL")])["ok"]


# ---- CLI ----
@pytest.fixture(autouse=True)
def _host_independent(monkeypatch):
    """The real checks stat root-owned files; the CLI harness has tmp files."""
    for name in ("_perm_problems", "_secret_problems"):
        monkeypatch.setattr(f"csb.cli.cmd_doctor.{name}", lambda *a: [])
    monkeypatch.setattr("csb.cli.cmd_doctor._executor_env_problems", lambda cfg: [])
    monkeypatch.setattr("csb.cli.cmd_doctor._is_root", lambda: False)  # the suite may run as root


def _checks(out):
    return {c["name"]: c["status"] for c in out["data"]["checks"]}


def test_cli_doctor_green_when_on(cli, svc):
    cli("config", "apply")
    cli("on")
    svc.tunnel.running = True  # the daemon (not the CLI) runs the tunnel
    code, out = cli.js("doctor")
    assert code == 0 and out["ok"] and "FAIL" not in json.dumps(out)
    assert _checks(out)["ssh.web-1"] == "PASS" and _checks(out)["executor.state"] == "PASS"
    assert cli("doctor", "--strict").exit_code == 60  # service not running => WARN


def test_cli_doctor_exit_60_when_executor_down(cli, svc):
    svc.exec.down = True
    code, out = cli.js("doctor")
    assert code == 60 and out["error"]["code"] == "doctor_failed" and _checks(out)["executor.socket"] == "FAIL"


def test_cli_doctor_prod_json_and_fix_conflict(cli, svc):
    cli("config", "apply")
    cli("on")
    svc.tunnel.running = True
    assert cli.js("doctor", "--prod")[0] == 0
    assert cli("doctor", "--prod", "--fix").exit_code == 2


def test_cli_doctor_fix_applies_drift(cli, svc):
    cfg = svc.store_obj.load()
    svc.store_obj.save(cfg.model_copy(update={"tunnel": cfg.tunnel.model_copy(update={"provider": "cloudflare", "name": "t"})}))
    cli("on")
    assert _checks(cli.js("doctor")[1])["config.drift"] == "WARN"
    assert _checks(cli.js("doctor", "--fix")[1])["config.drift"] == "PASS"


def test_cli_doctor_unloadable_config_is_fail(tmp_path):
    from tests.unit.cli.conftest import Cli, FakeRuntime
    code, out = Cli(FakeRuntime(tmp_path, with_config=False)).js("doctor")
    assert code == 60 and out["data"]["checks"][0]["name"] == "config.load"


def test_socket_check_never_crashes_on_eacces(tmp_path):
    def deny():
        raise PermissionError(13, "Permission denied")
    c = _run(_env(tmp_path, socket_present=deny))["control.socket"]
    assert c.status == "WARN" and "Permission denied" in c.detail and "/run/csb" in c.detail
