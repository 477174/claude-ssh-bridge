from __future__ import annotations

import json


def test_service_install_status_uninstall(cli, svc):
    code, out = cli.js("service", "install")
    assert code == 0 and "csb" in svc._sup.units and "csb" in svc._sup.running and out["data"]["started"] is True
    assert cli.js("service", "status")[1]["data"]["running"] is True
    assert cli.js("service", "uninstall")[0] == 0 and "csb" not in svc._sup.units


def test_service_install_create_user_confirmed(cli, svc):
    assert cli("--yes", "service", "install", "--create-user").exit_code == 0 and svc.users.created == ["csb"]


def test_service_install_create_user_declined_warns(cli, svc):
    r = cli("service", "install", "--create-user", input="n\n")
    assert r.exit_code == 0 and "DEGRADED same-user mode" in r.output and svc.users.created == []


def test_service_install_without_user_warns(cli):
    assert "DEGRADED same-user mode" in cli("service", "install").output


def test_service_install_no_start(cli, svc):
    assert cli("service", "install", "--no-start").exit_code == 0 and "csb" not in svc._sup.running


def test_service_install_reloads_systemd_before_start(cli, svc):
    calls = []

    async def reload() -> None:
        calls.append(("reload", "csb" in svc._sup.running))
    svc._sup.reload = reload
    assert cli("service", "install").exit_code == 0 and calls == [("reload", False)]


def test_service_bad_supervisor_and_system(cli):
    assert cli("service", "install", "--supervisor", "bogus").exit_code == 2
    assert cli("service", "install", "--system").exit_code == 2


def test_tunnel_status(cli, svc):
    svc._tunnel.running = True
    code, out = cli.js("tunnel", "status")
    assert code == 0 and out["data"]["connections"] == 4 and out["data"]["ingress_active"] is True


def _cloudflare(svc):
    cfg = svc.store_obj.load()
    svc.store_obj.save(cfg.model_copy(update={"tunnel": cfg.tunnel.model_copy(update={"provider": "cloudflare", "name": "tun"})}))


def test_tunnel_setup_provider_none_prints_guidance(cli):
    code, out = cli.js("tunnel", "setup")
    assert code == 0 and out["data"]["provider"] == "none"


def test_tunnel_setup_no_api_prints_steps(cli, svc):
    _cloudflare(svc)
    r = cli("tunnel", "setup", "--no-api")
    assert r.exit_code == 0 and "Access application" in r.stdout and svc._tunnel.setups == []


def test_tunnel_setup_dry_run_default_then_apply(cli, svc, tmp_path):
    _cloudflare(svc)
    tok = tmp_path / "tok"
    tok.write_text("SECRET-TOKEN\n")
    tok.chmod(0o600)
    r = cli("tunnel", "setup", "--api-token-file", str(tok))
    assert r.exit_code == 0 and svc.api_args[2] is True and svc._tunnel.setups == [] and "SECRET-TOKEN" not in r.output
    code, out = cli.js("tunnel", "setup", "--api-token-file", str(tok), "--apply")
    assert code == 0 and svc.api_args[2] is False and svc._tunnel.setups == [("tun", "csb.example.com", 8765)]
    assert svc.store_obj.load().auth.audience == out["data"]["audience"] and "SECRET-TOKEN" not in json.dumps(out)


def test_tunnel_setup_rejects_open_token_perms(cli, svc, tmp_path):
    _cloudflare(svc)
    tok = tmp_path / "tok"
    tok.write_text("x")
    tok.chmod(0o644)
    assert cli.js("tunnel", "setup", "--api-token-file", str(tok))[0] == 2


def test_tunnel_setup_builtin_skips_access_provisioning(cli, svc, tmp_path):
    _cloudflare(svc)
    cfg = svc.store_obj.load()
    svc.store_obj.save(cfg.model_copy(update={"auth": cfg.auth.model_copy(update={"provider": "builtin"})}))
    svc.api_args = None
    code, out = cli.js("tunnel", "setup")
    assert code == 0 and out["data"]["api"] is False and svc._tunnel.setups == [] and svc.api_args is None
    code, out = cli.js("tunnel", "setup", "--apply")
    assert code == 0 and svc._tunnel.setups == [("tun", "csb.example.com", 8765)] and svc.api_args is None
    assert svc.store_obj.load().auth.audience == cfg.auth.audience


def test_connector_claude_rules_and_url(cli):
    code, out = cli.js("connector", "instructions", "--client", "claude")
    d = out["data"]
    assert code == 0 and d["url"] == "https://csb.example.com/mcp"
    assert d["settings"]["permissions"]["ask"] == ["mcp__csb__ssh_exec", "mcp__csb__ssh_read"]
    r = cli("connector", "instructions", "--client", "claude", "--name", "mybridge")
    assert "mcp__mybridge__ssh_exec" in r.stdout and "mcp__mybridge__ssh_read" in r.stdout and "mcp__csb__" not in r.stdout


def test_connector_generic_and_format_json(cli):
    r = cli("connector", "instructions", "--client", "generic", "--format", "json")
    d = json.loads(r.stdout)
    assert d["client"] == "generic" and "tools" in d
    assert cli("connector", "instructions", "--client", "bogus").exit_code == 2


def test_service_harden_resolves_a_relative_audit_path_in_the_state_dir(cli, svc, monkeypatch):
    """schema 2: audit.path is state-relative; `csb service harden` must seal the SERVICE user's audit file, not <cwd>/audit.jsonl."""
    seen = {}

    async def harden(audit, config_path, exe, **kw):
        seen["audit"] = audit
        return {"segments": {}}
    svc.root_ops = lambda: type("Ops", (), {"harden": staticmethod(harden), "run_argv": None})()
    monkeypatch.setattr("os.geteuid", lambda: 0)
    assert cli("service", "harden").exit_code == 0
    assert seen["audit"] == svc.store_obj.state_dir() / svc.store_obj.load().audit.path and seen["audit"].is_absolute()


def test_service_harden_uses_the_install_exe_like_setup(cli, svc, monkeypatch):
    """Setup's hardening check renders the seal unit with the install.json exe; the CLI must use the same or it never converges."""
    seen = {}

    async def harden(audit, config_path, exe, **kw):
        seen["exe"] = exe
        return {"segments": {}}
    svc.root_ops = lambda: type("Ops", (), {"harden": staticmethod(harden), "run_argv": None})()
    monkeypatch.setattr("os.geteuid", lambda: 0)
    monkeypatch.setattr("csb.cli.cmd_service.read_install_exe", lambda: "/opt/csb/bin/csb")
    assert cli("service", "harden").exit_code == 0
    assert seen["exe"] == "/opt/csb/bin/csb"
