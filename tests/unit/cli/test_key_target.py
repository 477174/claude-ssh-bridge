from __future__ import annotations

from tests.unit.cli.conftest import PUB


def test_key_generate_show_rotate(cli, svc):
    code, out = cli.js("key", "generate")
    assert code == 0 and out["data"]["public_key"] == PUB
    assert cli.js("key", "generate")[0] == 2  # exists
    assert cli.js("key", "generate", "--force")[0] == 0
    assert cli.js("key", "show-pub")[1]["data"]["public_key"] == PUB
    code, out = cli.js("key", "rotate")
    assert code == 0 and out["data"]["committed"] is False
    code, out = cli.js("key", "rotate", "--commit")
    assert code == 0 and out["data"]["committed"] is True
    assert cli.js("key", "rotate", "--commit")[0] == 2  # nothing pending


def test_show_pub_without_key(cli):
    assert cli.js("key", "show-pub")[0] == 2


def test_authorized_key_line(cli):
    cli("key", "generate")
    code, out = cli.js("target", "authorized-key", "web-1")
    line = out["data"]["authorized_key"]
    assert code == 0 and 'from="198.51.100.7/32"' in line and "restrict" in line and "command=" in line
    # prod-db has no egress_cidrs and no allow_any_source => refused
    assert cli.js("target", "authorized-key", "prod-db")[0] == 2
    assert cli.js("target", "authorized-key", "ghost")[0] == 2


def test_plan_has_no_side_effect(cli, svc):
    cli("key", "generate")
    code, out = cli.js("target", "plan", "web-1", "--via", "admin")
    assert code == 0 and "via admin" in out["data"]["plan"] and svc._installer.installed == {}


def test_install_dry_run_installs_nothing(cli, svc):
    cli("key", "generate")
    code, out = cli.js("target", "install", "web-1", "--dry-run")
    assert code == 0 and out["data"]["dry_run"] and svc._installer.installed == {}


def test_install_requires_confirmation(cli, svc):
    cli("key", "generate")
    r = cli("target", "install", "web-1", input="n\n")
    assert r.exit_code == 130 and svc._installer.installed == {}
    r = cli("target", "install", "web-1", input="y\n")
    assert r.exit_code == 0 and "web-1" in svc._installer.installed
    inst = svc._installer.installed["web-1"]
    assert "mode=open" in inst["conf"] and 'from="198.51.100.7/32"' in inst["line"]


def test_install_yes_skips_prompt(cli, svc):
    cli("key", "generate")
    assert cli("target", "install", "web-1", "--yes").exit_code == 0
    assert svc.confirm_seen == [True]


def test_install_create_user_unsupported_and_bad_mode(cli):
    cli("key", "generate")
    assert cli.js("target", "install", "web-1", "--create-user", "--yes")[0] == 2
    assert cli("target", "install", "web-1", "--gate-mode", "bogus", "--yes").exit_code == 2


def test_uninstall_and_status(cli, svc):
    cli("key", "generate")
    cli("target", "install", "web-1", "--yes")
    assert cli.js("target", "status", "web-1")[1]["data"]["installed"] is True
    assert cli.js("target", "uninstall", "web-1", "--yes")[0] == 0
    assert cli.js("target", "status", "web-1")[1]["data"]["installed"] is False
