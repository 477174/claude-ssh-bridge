from __future__ import annotations

import asyncio
from types import SimpleNamespace

from csb.application.doctor import Check, DoctorEnv, run_doctor, summarize
from tests.fakes.ports import FakeAuditSink, FakeProcessSupervisor, FakeTunnelController
from tests.fakes.samples import sample_config
from tests.unit.cli.conftest import Exec


def _env(tmp_path, **over):
    cfg = over.pop("cfg", None) or sample_config()

    async def s(v):
        return v

    base = dict(
        cfg=cfg, state={"enabled": False}, executor=Exec(cfg.aliases), tunnel=FakeTunnelController(),
        audit=FakeAuditSink(), service_status=lambda: FakeProcessSupervisor(tmp_path).status("csb"),
        which=lambda b: "/usr/bin/" + b, jwks_status=lambda: s("ok"), jwt_selftest=lambda: s("ok"),
        egress_ip=lambda alias: s("198.51.100.7"), http_status=lambda u: s(401), perm_problems=lambda: [],
        drift=lambda: [], hostkey_problems=lambda: [], path_exists=lambda p: True, socket_present=lambda: True,
        public_url="https://csb.example.com/mcp")
    base.update(over)
    return DoctorEnv(**base)


def _by(checks):
    return {c.name: c for c in checks}


def test_all_pass_except_alias_without_egress(tmp_path):
    c = _by(asyncio.run(run_doctor(_env(tmp_path))))
    assert c["ssh.web-1"].status == "PASS" and c["egress.web-1"].status == "PASS" and "tunnel.cloudflared" not in c
    assert c["egress.prod-db"].status == "FAIL"  # no from= and not allow_any_source
    assert c["service.state"].status == "WARN"


def test_egress_mismatch_fails(tmp_path):
    c = _by(asyncio.run(run_doctor(_env(tmp_path, egress_ip=lambda alias: _async("203.0.113.9")))))
    assert c["egress.web-1"].status == "FAIL" and "203.0.113.9" in c["egress.web-1"].detail


async def _async(v):
    return v


def test_allow_any_source_warns(tmp_path):
    from csb.config.schema import AliasCfg
    from tests.fakes.samples import HOST_FP, HOST_KEY
    cfg = sample_config(aliases={"a": AliasCfg(host="h", user="u", host_key=HOST_KEY, host_key_fingerprint=HOST_FP, allow_any_source=True)})
    c = _by(asyncio.run(run_doctor(_env(tmp_path, cfg=cfg))))
    assert c["egress.a"].status == "WARN"


def test_probe_failure_and_tamper_and_jwt(tmp_path):
    env = _env(tmp_path)
    env.executor.fail_probe.add("web-1")

    async def boom():
        raise RuntimeError("bad sig")
    env.jwt_selftest = boom
    asyncio.run(env.audit.append("X", {}))
    env.audit.tamper()
    c = _by(asyncio.run(run_doctor(env)))
    assert c["ssh.web-1"].status == "FAIL" and c["auth.jwt_selftest"].status == "FAIL" and c["audit.chain"].status == "FAIL"


def test_cloudflare_checks_only_for_cloudflare(tmp_path):
    cfg = sample_config()
    assert "tunnel.cloudflared" not in _by(asyncio.run(run_doctor(_env(tmp_path, cfg=cfg))))
    cf = cfg.model_copy(update={"tunnel": cfg.tunnel.model_copy(update={"provider": "cloudflare", "name": "t"})})

    c = _by(asyncio.run(run_doctor(_env(tmp_path, cfg=cf, which=lambda b: None))))
    assert c["tunnel.cloudflared"].status == "FAIL" and c["tunnel.credentials"].status == "WARN"


def test_prod_public_200_fails(tmp_path):
    cf = sample_config()
    cf = cf.model_copy(update={"tunnel": cf.tunnel.model_copy(update={"provider": "cloudflare", "name": "t"})})
    c = _by(asyncio.run(run_doctor(_env(tmp_path, cfg=cf, prod=True, http_status=lambda u: _async(200)))))
    assert c["public.unauthenticated"].status == "FAIL"
    c = _by(asyncio.run(run_doctor(_env(tmp_path, cfg=cf, prod=True))))
    assert c["public.unauthenticated"].status == "PASS"


def test_egress_unknown_ip_warns(tmp_path):
    c = _by(asyncio.run(run_doctor(_env(tmp_path, egress_ip=lambda alias: _async(None)))))
    assert c["egress.web-1"].status == "WARN"


def test_root_and_summary_strict():
    assert summarize([Check("a", "WARN")], strict=False)["ok"] and not summarize([Check("a", "WARN")], strict=True)["ok"]
    assert not summarize([Check("a", "FAIL")])["ok"]


def test_cli_doctor_fails_exit_60_json(cli):
    code, out = cli.js("doctor")
    assert code == 60 and out["error"]["code"] == "doctor_failed"  # prod-db has no egress_cidrs
    assert {c["status"] for c in out["data"]["checks"]} <= {"PASS", "WARN", "FAIL"}


def test_cli_doctor_green(cli, svc):
    _only_web1(svc)
    cli("config", "apply")
    code, out = cli.js("doctor")
    assert code == 0 and out["ok"] and "FAIL" not in json_dump(out)
    # WARN (service not running, drift none) fails under --strict
    assert cli("doctor", "--strict").exit_code == 60


def _only_web1(svc):
    cfg = svc.store_obj.load()
    svc.store_obj.save(cfg.model_copy(update={"aliases": {"web-1": cfg.aliases["web-1"]}}))


def json_dump(o):
    import json
    return json.dumps(o)


def test_cli_doctor_prod_json_and_fix_conflict(cli, svc):
    _only_web1(svc)
    cli("config", "apply")
    assert cli.js("doctor", "--prod")[0] == 0
    assert cli("doctor", "--prod", "--fix").exit_code == 2


def test_cli_doctor_fix_applies_drift(cli, svc):
    _only_web1(svc)
    code, out = cli.js("doctor")
    assert {c["name"]: c["status"] for c in out["data"]["checks"]}["config.drift"] == "WARN"
    code, out = cli.js("doctor", "--fix")
    assert {c["name"]: c["status"] for c in out["data"]["checks"]}["config.drift"] == "PASS"


def test_cli_doctor_unloadable_config_is_fail(tmp_path):
    from tests.unit.cli.conftest import Cli, FakeRuntime
    code, out = Cli(FakeRuntime(tmp_path, with_config=False)).js("doctor")
    assert code == 60 and out["data"]["checks"][0]["name"] == "config.load"


def test_doctor_is_read_only(cli, svc):
    before = sorted(p.name for p in svc.root.rglob("*"))
    cli("doctor", "--prod")
    assert sorted(p.name for p in svc.root.rglob("*")) == before
