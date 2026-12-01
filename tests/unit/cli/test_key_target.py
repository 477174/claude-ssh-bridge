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
    # prod-db has no egress_cidrs and no allow_any_source => refused (config error)
    assert cli.js("target", "authorized-key", "prod-db")[0] == 2
    assert cli.js("target", "authorized-key", "ghost")[0] == 10


def test_plan_has_no_side_effect(cli, svc):
    code, out = cli.js("target", "plan", "web-1", "--via", "admin")
    assert code == 0 and "via admin" in out["data"]["plan"] and svc._installer.installed == {}


def test_install_dry_run_installs_nothing(cli, svc):
    code, out = cli.js("target", "install", "web-1", "--dry-run")
    assert code == 0 and out["data"]["dry_run"] and svc._installer.installed == {}


def test_install_requires_confirmation(cli, svc):
    r = cli("target", "install", "web-1", input="n\n")
    assert r.exit_code == 130 and svc._installer.installed == {}
    r = cli("target", "install", "web-1", input="y\n")
    assert r.exit_code == 0 and "web-1" in svc._installer.installed


def test_install_yes_skips_prompt(cli, svc):
    assert cli("target", "install", "web-1", "--yes").exit_code == 0
    assert svc.confirm_seen == [True]


def test_install_has_no_create_user_flag(cli):
    assert cli("target", "install", "web-1", "--create-user", "--yes").exit_code == 2


def test_uninstall_requires_confirmation_and_status(cli, svc):
    cli("target", "install", "web-1", "--yes")
    assert cli.js("target", "status", "web-1")[1]["data"]["installed"] is True
    assert cli("target", "uninstall", "web-1", input="n\n").exit_code == 130
    assert cli.js("target", "uninstall", "web-1", "--yes")[0] == 0
    assert cli.js("target", "status", "web-1")[1]["data"]["installed"] is False


def test_refresh_source_noop_when_ip_unchanged(cli, svc):
    code, out = cli.js("target", "refresh-source", "web-1", "--yes")
    assert code == 0 and out["data"]["changed"] == [] and svc._installer.installed == {}


def test_refresh_source_updates_config_reinstalls_and_probes(cli, svc):
    svc.egress = "203.0.113.9"
    assert "csb config apply" in cli("target", "refresh-source", "web-1", "--yes").output
    svc.egress = "203.0.113.10"
    code, out = cli.js("target", "refresh-source", "web-1", "--yes")
    assert code == 0 and out["data"]["ok"] is True
    assert svc.store_obj.load().aliases["web-1"].egress_cidrs == ("203.0.113.10/32",)
    assert "web-1" in svc._installer.installed


def test_refresh_source_keep_previous_and_all(cli, svc):
    svc.egress = "203.0.113.9"
    assert cli.js("target", "refresh-source", "--all", "--keep-previous", "--yes")[0] == 0
    assert svc.store_obj.load().aliases["web-1"].egress_cidrs == ("203.0.113.9/32", "198.51.100.7/32")
    assert "prod-db" in svc._installer.installed  # --all includes aliases whose cidrs were empty


def test_refresh_source_needs_confirmation_and_alias_xor_all(cli, svc):
    svc.egress = "203.0.113.9"
    assert cli("target", "refresh-source", "web-1", input="n\n").exit_code == 130
    assert svc.store_obj.load().aliases["web-1"].egress_cidrs == ("198.51.100.7/32",) and svc._installer.installed == {}
    assert cli("target", "refresh-source").exit_code == 2
    assert cli("target", "refresh-source", "web-1", "--all").exit_code == 2


def test_refresh_source_reverts_config_when_install_fails(cli, svc):
    svc.egress = "203.0.113.9"
    r = cli("target", "refresh-source", "web-1")  # declined at the installer => config restored
    assert r.exit_code == 130
    assert svc.store_obj.load().aliases["web-1"].egress_cidrs == ("198.51.100.7/32",)
