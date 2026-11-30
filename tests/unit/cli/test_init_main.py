from __future__ import annotations

from tests.unit.cli.conftest import PUB, Cli, FakeRuntime

NI = ["init", "--non-interactive", "--auth-provider", "oidc_jwt", "--issuer", "https://idp.example.com/",
      "--jwks-url", "https://idp.example.com/jwks.json", "--audience", "aud1", "--email", "me@example.com",
      "--tunnel-provider", "none", "--hostname", "csb.example.com"]


def fresh(tmp_path):
    return Cli(FakeRuntime(tmp_path, with_config=False))


def test_init_non_interactive_writes_config_key_and_artefacts(tmp_path):
    c = fresh(tmp_path)
    code, out = c.js(*NI, "--port", "9001")
    cfg = c.svc.store_obj.load()
    assert code == 0 and cfg.server.port == 9001 and cfg.auth.allowed_emails == ("me@example.com",)
    assert out["data"]["public_key"] == PUB and (tmp_path / "ssh" / "id_ed25519").exists()
    assert (tmp_path / "ssh" / "config").exists()


def test_init_non_interactive_missing_required(tmp_path):
    code, out = fresh(tmp_path).js("init", "--non-interactive")
    assert code == 2 and "hostname" in out["error"]["message"]
    code, out = fresh(tmp_path).js("init", "--non-interactive", "--auth-provider", "oidc_jwt", "--hostname", "csb.example.com")
    assert code == 2


def test_init_cloudflare_access_needs_team_domain(tmp_path):
    code, out = fresh(tmp_path).js("init", "--non-interactive", "--auth-provider", "cloudflare_access", "--audience", "a", "--email", "me@example.com",
                                   "--hostname", "csb.example.com", "--tunnel-name", "t")
    assert code == 2 and "team-domain" in out["error"]["message"]


def test_init_refuses_overwrite_without_force(cli):
    assert cli.js(*NI)[0] == 2


def test_init_force_overwrites(cli, svc):
    assert cli.js(*NI, "--force", "--port", "9002")[0] == 0 and svc.store_obj.load().server.port == 9002


def test_init_interactive_prompts(tmp_path):
    c = fresh(tmp_path)
    answers = "oidc_jwt\nme@example.com\naud1\nhttps://idp.example.com/\nhttps://idp.example.com/jwks.json\nnone\ncsb.example.com\n8765\nn" + "\n"  # last: decline service user
    r = c("init", input=answers)
    assert r.exit_code == 0, r.output
    assert c.svc.store_obj.load().tunnel.hostname == "csb.example.com"


def test_init_import_aliases_requires_fingerprint_confirmation(tmp_path, monkeypatch):
    conf = tmp_path / "ssh_config"
    conf.write_text("Host web-*\n  HostName w.example.com\n  User deploy\n")
    monkeypatch.setattr("csb.cli.cmd_alias.USER_SSH_CONFIG", conf)
    c = fresh(tmp_path)
    r = c(*NI, "--import-aliases", "web-9", input="y\n")
    assert r.exit_code == 0 and "web-9" in c.svc.store_obj.load().aliases
    c2 = fresh(tmp_path / "b")
    assert c2(*NI, "--import-aliases", "web-9", input="n\n").exit_code == 130


def test_init_no_service_user(tmp_path):
    c = fresh(tmp_path)
    code, out = c.js(*NI, "--no-service-user")
    assert code == 0 and out["data"]["service_user"] is None and c.svc.users.created == []


def test_init_creates_service_user_only_with_confirmation(tmp_path):
    c = fresh(tmp_path)
    code, out = c.js("--yes", *NI)
    assert code == 0 and out["data"]["service_user"] == "created" and c.svc.users.created == ["csb"]


def test_init_declined_service_user_degrades_with_warning(tmp_path):
    c = fresh(tmp_path)  # non-interactive without --yes => declined
    r = c(*NI)
    assert r.exit_code == 0 and "DEGRADED same-user mode" in r.output and c.svc.users.created == []


def test_json_error_shape_and_exit_code(cli):
    code, out = cli.js("alias", "remove", "ghost")
    assert code == 10 and out == {"ok": False, "error": {"code": "alias_not_allowed", "message": "alias 'ghost' is not configured"}}


def test_text_error_goes_to_stderr_with_code(cli):
    r = cli("alias", "remove", "ghost")
    assert r.exit_code == 10 and "error[alias_not_allowed]" in r.output


def test_quiet_suppresses_text(cli):
    assert cli("-q", "alias", "list").stdout.strip() == ""


def test_unknown_command_is_usage_error(cli):
    assert cli("frobnicate").exit_code == 2


def test_help_lists_every_command(cli):
    out = cli("--help").stdout
    for name in ("init", "config", "alias", "key", "target", "tunnel", "on", "off", "status", "panic", "serve",
                 "service", "approve", "deny", "pending", "logs", "audit", "doctor", "connector"):
        assert name in out


def test_pyproject_script_entry():
    import tomllib
    from pathlib import Path
    d = tomllib.loads((Path(__file__).resolve().parents[3] / "pyproject.toml").read_text())
    assert d["project"]["scripts"]["csb"] == "csb.cli.main:app"


def test_sshconf_first_value_wins_and_patterns(tmp_path):
    from csb.cli.sshconf import effective
    f = tmp_path / "c"
    f.write_text("Host a b\n  HostName first.example.com\n  User u1\nHost *\n  User u2\n  Port 2200\n  ProxyJump jump\nHost !a *\n  Port 1\n")
    assert effective("a", f) == {"hostname": "first.example.com", "user": "u1", "port": "2200", "proxyjump": "jump"}
    assert effective("zzz", f)["hostname"] == "zzz" and effective("zzz", f)["port"] == "2200"
    assert effective("x", tmp_path / "missing") == {"hostname": "x"}


def test_jwt_selftest_rs256_and_es256():
    import asyncio

    from csb.cli.selftest import jwt_selftest
    from csb.config.schema import AuthCfg
    from tests.fakes.samples import sample_config
    cfg = sample_config()
    assert "rejected" in asyncio.run(jwt_selftest(cfg))
    es = cfg.model_copy(update={"auth": AuthCfg(**{**cfg.auth.model_dump(), "algorithms": ("ES256",)})})
    assert "ES256" in asyncio.run(jwt_selftest(es))
