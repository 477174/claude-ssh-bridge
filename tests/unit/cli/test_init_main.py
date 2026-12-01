from __future__ import annotations


def test_init_is_replaced_by_setup(cli):
    code, out = cli.js("init")
    assert code == 2 and "sudo csb setup" in out["error"]["message"]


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
    for name in ("init", "config", "alias", "tunnel", "on", "off", "status", "panic", "serve",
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
