from __future__ import annotations

import json
from pathlib import Path

from csb.cli.cmd_config import set_path


def test_show_effective_json(cli):
    code, out = cli.js("config", "show")
    assert code == 0 and out["ok"] and out["data"]["server"]["port"] == 8765


def test_show_schema(cli):
    r = cli("config", "show", "--schema")
    assert r.exit_code == 0 and "properties" in json.loads(r.stdout)


def test_show_text_reads_file(cli, svc):
    svc.store_obj.path().write_text("# raw\n")
    r = cli("config", "show")
    assert r.exit_code == 0 and "# raw" in r.stdout


def test_missing_config_exit_2(tmp_path):
    from tests.unit.cli.conftest import Cli, FakeRuntime
    c = Cli(FakeRuntime(tmp_path, with_config=False))
    code, out = c.js("config", "validate")
    assert code == 2 and out["error"]["code"] == "config_invalid"


def test_insecure_perms_exit_2(cli, svc):
    svc.store_obj.insecure = True
    code, out = cli.js("config", "validate")
    assert code == 2 and out["error"]["code"] == "insecure_permissions"


def test_validate_provider_hook_failure(cli, svc):
    svc.bad_providers = True
    assert cli.js("config", "validate")[0] == 2


def _cloudflare(svc):
    """Drift needs a derived artefact: only the cloudflare provider has one (cloudflared.yml)."""
    cfg = svc.store_obj.load()
    svc.store_obj.save(cfg.model_copy(update={"tunnel": cfg.tunnel.model_copy(update={"provider": "cloudflare", "name": "t"})}))


def test_validate_ok_and_strict_drift(cli, svc):
    _cloudflare(svc)
    assert cli("config", "validate").exit_code == 0
    code, out = cli.js("config", "validate", "--strict")
    assert code == 2 and out["error"]["code"] == "config_drift"


def test_apply_dry_run_then_apply_then_strict_ok(cli, svc):
    _cloudflare(svc)
    code, out = cli.js("config", "apply", "--dry-run")
    assert code == 0 and out["data"]["changed"] and out["data"]["dry_run"]
    assert not (svc.root / "cloudflared.yml").exists()
    assert cli("config", "apply").exit_code == 0
    assert (svc.root / "cloudflared.yml").exists()
    assert cli("config", "validate", "--strict").exit_code == 0
    assert cli.js("config", "apply")[1]["data"]["changed"] == []


def test_set_typed_value(cli, svc):
    code, _ = cli.js("config", "set", "server.port", "9000")
    assert code == 0 and svc.store_obj.load().server.port == 9000
    assert cli.js("config", "set", "approval.channels", '["cli"]')[0] == 0
    assert svc.store_obj.load().approval.channels == ("cli",)


def test_set_invalid_rejected_and_unchanged(cli, svc):
    code, _out = cli.js("config", "set", "server.port", "80")
    assert code == 2 and svc.store_obj.load().server.port == 8765
    assert cli.js("config", "set", "nope.x", "1")[0] == 2
    assert cli.js("config", "set", "server.bind_host", "0.0.0.0")[0] == 2


def test_set_path_alias_field():
    d = {"aliases": {"a": {"port": 22}}}
    set_path(d, "aliases.a.port", 2222)
    assert d["aliases"]["a"]["port"] == 2222


def test_edit_validates_before_replace(cli, svc):
    path = svc.store_obj.path()
    path.write_text("ORIGINAL")
    svc.edit_text = "not = valid ["
    code, _ = cli.js("config", "edit")
    assert code == 2 and path.read_text() == "ORIGINAL"
    assert not list(Path(path.parent).glob(".config.toml.edit"))
