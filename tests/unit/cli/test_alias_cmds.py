from __future__ import annotations

from tests.fakes.samples import HOST_FP, HOST_KEY


def test_list_json_and_table(cli):
    code, out = cli.js("alias", "list")
    assert code == 0 and [r["alias"] for r in out["data"]] == ["prod-db", "web-1"]
    r = cli("alias", "list")
    assert "ALIAS" in r.stdout and "web-1" in r.stdout


def test_add_imports_ssh_config_and_pins_after_confirmation(cli, svc):
    r = cli("alias", "add", "new-1", "--egress-cidr", "198.51.100.9/32", input="y\n")
    assert r.exit_code == 0, r.output
    a = svc.store.load().aliases["new-1"]
    assert (a.host, a.user, a.port) == ("h.example.com", "deploy", 22)
    assert a.host_key == HOST_KEY and a.host_key_fingerprint == HOST_FP
    assert HOST_KEY.split()[1] in (svc.root / "ssh" / "known_hosts").read_text()  # config apply ran


def test_add_declined_does_not_pin(cli, svc):
    r = cli("alias", "add", "new-1", input="n\n")
    assert r.exit_code == 2 and "new-1" not in svc.store.load().aliases


def test_add_eof_on_confirm_is_user_abort(cli, svc):
    assert cli("alias", "add", "new-1", input="").exit_code == 130


def test_add_yes_fingerprint_non_interactive(cli, svc):
    r = cli("alias", "add", "n2", "--host", "x.example.com", "--user", "u", "--port", "2222",
            "--yes-fingerprint", HOST_FP)
    assert r.exit_code == 0 and svc.store.load().aliases["n2"].port == 2222


def test_add_wrong_fingerprint_exit_22(cli, svc):
    code, out = cli.js("alias", "add", "n2", "--host", "x.example.com", "--user", "u", "--yes-fingerprint", "SHA256:bad")
    assert code == 22 and out["error"]["code"] == "host_key_mismatch" and "n2" not in svc.store.load().aliases


def test_add_duplicate_and_bad_name(cli):
    assert cli.js("alias", "add", "web-1")[0] == 2
    assert cli.js("alias", "add", "bad name!", "--host", "h", "--user", "u")[0] == 2


def test_remove(cli, svc):
    assert cli.js("alias", "remove", "prod-db")[0] == 0
    assert "prod-db" not in svc.store.load().aliases
    assert cli.js("alias", "remove", "ghost")[0] == 2


def test_remove_refuses_proxy_jump_target(cli, svc):
    cli.js("alias", "add", "inner", "--host", "i", "--user", "u", "--proxy-jump", "web-1", "--yes-fingerprint", HOST_FP)
    assert cli.js("alias", "remove", "web-1")[0] == 2


def test_test_one_all_and_failure(cli, svc):
    code, out = cli.js("alias", "test", "web-1")
    assert code == 0 and out["data"][0]["ok"]
    assert cli.js("alias", "test", "--all")[0] == 0
    svc._exec.fail_probe.add("web-1")
    code, out = cli.js("alias", "test", "--all")
    assert code == 20 and out["error"]["code"] == "ssh_error"


def test_test_needs_exactly_one_target(cli):
    assert cli("alias", "test").exit_code == 2
    assert cli("alias", "test", "web-1", "--all").exit_code == 2
