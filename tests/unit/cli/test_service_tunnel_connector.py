from __future__ import annotations

import json

import pytest


def test_service_install_status_uninstall(cli, svc):
    code, out = cli.js("service", "install")
    assert code == 0 and "csb" in svc._sup.units
    unit = svc._sup.units["csb"].read_text()
    assert "ExecStart=/usr/bin/csb serve --config" in unit and "ProtectHome=tmpfs" in unit
    svc._sup.running.add("csb")
    assert cli.js("service", "status")[1]["data"]["running"] is True
    assert cli.js("service", "uninstall")[0] == 0 and "csb" not in svc._sup.units


def test_service_install_reloads_systemd_before_start(cli, svc):
    calls = []

    async def reload() -> None:
        calls.append("reload")
    svc._sup.reload = reload
    assert cli("service", "install").exit_code == 0 and calls == ["reload"]


def test_service_foreground_installs_no_unit(cli, svc):
    assert cli("service", "install", "--supervisor", "foreground").exit_code == 0 and not svc._sup.units


def test_service_bad_supervisor_and_system(cli):
    assert cli("service", "install", "--supervisor", "bogus").exit_code == 2
    assert cli("service", "install", "--system").exit_code == 2


def test_tunnel_status(cli, svc):
    svc._tunnel.running = True
    code, out = cli.js("tunnel", "status")
    assert code == 0 and out["data"]["connections"] == 4 and out["data"]["ingress_active"] is True


def _cloudflare(svc):
    svc.cfg = svc.cfg.model_copy(update={"tunnel": svc.cfg.tunnel.model_copy(update={"provider": "cloudflare", "name": "tun"})})
    svc.store.save(svc.cfg)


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
    assert svc.store.load().auth.audience == out["data"]["audience"] and "SECRET-TOKEN" not in json.dumps(out)


def test_tunnel_setup_rejects_open_token_perms(cli, svc, tmp_path):
    _cloudflare(svc)
    tok = tmp_path / "tok"
    tok.write_text("x")
    tok.chmod(0o644)
    assert cli.js("tunnel", "setup", "--api-token-file", str(tok))[0] == 2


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
    assert d["client"] == "generic" and "jwt_header" in d
    assert cli("connector", "instructions", "--client", "bogus").exit_code == 2
