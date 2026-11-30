from __future__ import annotations

from tests.unit.cli.conftest import PUB


def _key(cli, svc):
    cli("key", "generate")
    return svc.root / "ssh" / "id_ed25519"


def test_on_via_daemon(cli, svc):
    svc.daemon = {}
    code, out = cli.js("on")
    assert code == 0 and svc.control_calls[-1][0] == "on" and svc.store.read_state() == {}


def test_on_without_daemon_writes_state_and_starts_supervisor(cli, svc):
    svc._sup.install("csb", "unit")
    code, out = cli.js("on")
    assert code == 0 and svc.store.read_state()["enabled"] is True and "csb" in svc._sup.running


def test_on_refused_while_panic_locked(cli, svc):
    svc.store.write_state({"enabled": False, "panic_locked": True})
    code, out = cli.js("on")
    assert code == 13 and out["error"]["code"] == "panic_locked"


def test_clear_panic_needs_confirmation_even_with_yes(cli, svc):
    svc._sup.install("csb", "unit")
    svc.store.write_state({"enabled": False, "panic_locked": True})
    assert cli("--yes", "on", "--clear-panic", input="n\n").exit_code == 130
    assert svc.store.read_state()["panic_locked"] is True
    assert cli("on", "--clear-panic", input="y\n").exit_code == 0
    assert svc.store.read_state()["panic_locked"] is False


def test_off_without_daemon_cuts_ingress(cli, svc):
    svc.store.write_state({"enabled": True, "panic_locked": False})
    assert cli("off").exit_code == 0
    assert svc.store.read_state()["enabled"] is False and svc._tunnel.ingress is False


def test_off_via_daemon_does_not_touch_state(cli, svc):
    svc.daemon = {}
    assert cli("off").exit_code == 0 and svc.control_calls[-1][0] == "off"


def test_panic_requires_confirmation(cli, svc):
    key = _key(cli, svc)
    assert cli("panic", input="n\n").exit_code == 130
    assert key.exists() and not svc.store.read_state()["panic_locked"]


def test_panic_without_daemon_persists_and_revokes_key(cli, svc):
    key = _key(cli, svc)
    code, out = cli.js("panic", "--yes")
    st = svc.store.read_state()
    assert code == 0 and st["panic_locked"] is True and st["enabled"] is False
    assert not key.exists() and key.with_name(key.name + ".revoked").exists()
    assert "target uninstall" in out["data"]["next_steps"] and out["data"]["key_revoked"] is True


def test_panic_via_daemon(cli, svc):
    svc.daemon = {}
    assert cli("panic", "--yes").exit_code == 0 and svc.control_calls[-1][0] == "panic"


def test_daemon_error_maps_to_exit_code(cli, svc):
    svc.daemon = {"fail": True}
    code, out = cli.js("panic", "--yes")
    assert code == 13 and out["error"]["code"] == "panic_locked"


def test_status_no_daemon_and_with_daemon(cli, svc):
    code, out = cli.js("status")
    d = out["data"]
    assert code == 0 and d["daemon"] is False and d["enabled"] is False and "drift" in d and "audit_head" in d
    svc.daemon = {}
    assert cli.js("status")[1]["data"]["daemon"] is True


def test_status_public_reachability(cli, svc):
    svc.cfg = svc.cfg.model_copy(update={"tunnel": svc.cfg.tunnel.model_copy(update={"provider": "cloudflare", "name": "t"})})
    svc.store.save(svc.cfg)
    assert cli.js("status")[1]["data"]["public_status"] == 401


def test_serve_start_enabled(cli, svc):
    assert cli("serve", "--start-enabled").exit_code == 0
    assert svc.served == [True] and svc.store.read_state()["enabled"] is True


def test_serve_stays_locked_after_panic(cli, svc):
    svc.store.write_state({"enabled": False, "panic_locked": True})
    assert cli("serve", "--start-enabled").exit_code == 0
    assert svc.served == [False] and svc.store.read_state()["enabled"] is False


def test_serve_accepts_config_flag_for_unit(cli, svc, tmp_path):
    assert cli("serve", "--config", str(tmp_path / "c.toml")).exit_code == 0
