from __future__ import annotations


def test_list_json_and_table(cli):
    code, out = cli.js("alias", "list")
    assert code == 0 and [r["alias"] for r in out["data"]] == ["prod-db", "web-1"]
    r = cli("alias", "list")
    assert "ALIAS" in r.stdout and "web-1" in r.stdout


def test_add_writes_only_the_name_no_host_details(cli, svc):
    code, out = cli.js("alias", "add", "new-1", "--read-pattern", "uptime")
    assert code == 0 and out["data"] == {"alias": "new-1"}
    a = svc.store_obj.load().aliases["new-1"]
    assert a.read_patterns == ("uptime",) and set(type(a).model_fields) == {"read_patterns"}


def test_add_duplicate_and_invalid_name(cli, svc):
    assert cli.js("alias", "add", "web-1")[0] == 2
    assert cli("alias", "add", "--", "-rf").exit_code != 0 and "-rf" not in svc.store_obj.load().aliases


def test_add_non_root_config_is_a_clear_error(cli, svc, monkeypatch):
    def deny(cfg):
        raise PermissionError("read-only")
    monkeypatch.setattr(svc.store_obj, "save", deny)
    code, out = cli.js("alias", "add", "new-1")
    assert code == 2 and "sudo" in out["error"]["message"]


def test_remove_and_unknown(cli, svc):
    assert cli("alias", "remove", "web-1").exit_code == 0 and "web-1" not in svc.store_obj.load().aliases
    code, out = cli.js("alias", "remove", "nope")
    assert code == 10 and out["error"]["code"] == "alias_not_allowed"


def test_test_goes_through_the_executor(cli, svc):
    svc.exec.on = True
    code, out = cli.js("alias", "test", "web-1")
    assert code == 0 and out["data"][0]["ok"] is True
    assert cli.js("alias", "test", "--all")[0] == 0


def test_test_while_executor_off_fails_with_bridge_disabled(cli, svc):
    code, out = cli.js("alias", "test", "web-1")
    assert code == 13 and out["error"]["code"] == "bridge_disabled"


def test_test_needs_exactly_one_target(cli):
    assert cli("alias", "test").exit_code == 2 and cli("alias", "test", "web-1", "--all").exit_code == 2
