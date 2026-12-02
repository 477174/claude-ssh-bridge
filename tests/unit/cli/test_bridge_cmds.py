"""csb on|off|panic|status|serve (Amendment 13): owner/root drive the executor socket + the daemon control socket; no prompt on `on`."""
from __future__ import annotations


def test_on_has_no_prompt_turns_executor_on_then_daemon(cli, svc):
    code, _out = cli.js("on")
    assert code == 0 and svc.exec.on is True and svc.exec.set_on_calls == [(True, "csb on")]
    assert [o for o, _ in svc.ops] == ["status", "on"]
    assert svc.store_obj.read_state()["enabled"] is True and svc.tunnel.ingress is True


def test_on_daemon_down_never_touches_executor(cli, svc):
    svc.daemon = False
    code, out = cli.js("on")
    assert code == 1 and "daemon not reachable" in out["error"]["message"]
    assert svc.exec.set_on_calls == [] and svc.exec.on is False


def test_on_refused_while_panic_locked_executor_stays_off(cli, svc):
    svc.store_obj.write_state({"enabled": False, "panic_locked": True})
    code, out = cli.js("on")
    assert code == 13 and out["error"]["code"] == "panic_locked" and svc.exec.set_on_calls == []


def test_on_daemon_refusal_rolls_the_executor_back_off(cli, svc):
    svc.store_obj.write_state({"enabled": False, "panic_locked": False, "tunnel_credential_destroyed": True})
    code, out = cli.js("on")
    assert code == 13 and out["error"]["code"] == "panic_locked"
    assert svc.exec.on is False and svc.exec.set_on_calls == [(True, "csb on"), (False, "csb on failed")]


def test_clear_panic_needs_confirmation_even_with_yes(cli, svc):
    svc.store_obj.write_state({"enabled": False, "panic_locked": True})
    assert cli("--yes", "on", "--clear-panic", input="n\n").exit_code == 130
    assert svc.store_obj.read_state()["panic_locked"] is True and svc.exec.on is False
    assert cli("on", "--clear-panic", input="y\n").exit_code == 0
    assert svc.store_obj.read_state()["panic_locked"] is False and svc.exec.on is True


def test_on_executor_unreachable_fails_closed(cli, svc):
    svc.exec.down = True
    code, out = cli.js("on")
    assert code == 32 and out["error"]["code"] == "executor_unavailable" and not svc.store_obj.read_state().get("enabled")


def test_off_executor_off_daemon_off(cli, svc):
    cli("on")
    code, _out = cli.js("off")
    assert code == 0 and svc.exec.on is False and (False, "csb off") in svc.exec.set_on_calls
    assert svc.store_obj.read_state()["enabled"] is False and svc.tunnel.ingress is False


def test_off_with_executor_down_still_turns_daemon_off_with_warning(cli, svc):
    cli("on")
    svc.exec.down = True
    code, out = cli.js("off")
    assert code == 0 and svc.store_obj.read_state()["enabled"] is False and out["data"]["warnings"]


def test_off_daemon_down_reports_error_but_executor_is_off(cli, svc):
    cli("on")
    svc.daemon = False
    code, _ = cli.js("off")
    assert code == 1 and svc.exec.on is False


def test_panic_requires_confirmation(cli, svc):
    cli("on")
    assert cli("panic", input="n\n").exit_code == 130
    assert svc.exec.on is True and not svc.store_obj.read_state().get("panic_locked")


def test_panic_cuts_everything_and_prints_steps(cli, svc):
    cli("on")
    code, out = cli.js("panic", "--yes")
    st = svc.store_obj.read_state()
    assert code == 0 and st["panic_locked"] is True and st["enabled"] is False
    assert svc.exec.on is False and svc.unit_stops == 1 and svc.tunnel.running is False
    assert out["data"]["executor_off"] is True and out["data"]["revocation_steps"]
    assert "csb on --clear-panic" in cli("panic", "--yes").stdout


def test_panic_without_root_warns_but_still_locks(cli, svc):
    from csb.errors import CsbError
    svc.unit_stop_error = CsbError("permission denied")
    code, out = cli.js("panic", "--yes")
    assert code == 0 and svc.store_obj.read_state()["panic_locked"] is True
    assert any("units not stopped" in w for w in out["data"]["warnings"])


def test_panic_with_executor_already_stopped(cli, svc):
    svc.exec.down = True
    code, _out = cli.js("panic", "--yes")
    assert code == 0 and svc.store_obj.read_state()["panic_locked"] is True


def test_status_reports_executor_and_daemon(cli, svc):
    code, out = cli.js("status")
    d = out["data"]
    assert code == 0 and d["daemon"] is True and d["executor"]["on"] is False and d["enabled"] is False
    cli("on")
    d = cli.js("status")[1]["data"]
    assert d["executor"]["on"] is True and d["enabled"] is True and "audit_head" in d


def test_status_daemon_down_and_executor_down(cli, svc):
    svc.daemon = False
    svc.exec.down = True
    code, out = cli.js("status")
    d = out["data"]
    assert code == 0 and d["daemon"] is False and d["executor"]["error"] == "executor_unavailable"


def test_status_public_reachability(cli, svc):
    cfg = svc.store_obj.load()
    svc.store_obj.save(cfg.model_copy(update={"tunnel": cfg.tunnel.model_copy(update={"provider": "cloudflare", "name": "t"})}))
    assert cli.js("status")[1]["data"]["public_status"] == 401


def test_serve_passes_start_enabled(cli, svc):
    assert cli("serve", "--start-enabled").exit_code == 0 and svc.served == [(None, True, None)]
    assert cli("serve").exit_code == 0 and svc.served[-1] == (None, False, None)


def test_serve_accepts_config_flag_for_unit(cli, svc, tmp_path):
    assert cli("serve", "--config", str(tmp_path / "c.toml")).exit_code == 0
    assert svc.served == [(tmp_path / "c.toml", False, None)]


def test_serve_allow_uid_repeatable(cli, svc):
    assert cli("serve", "--allow-uid", "1000", "--allow-uid", "0").exit_code == 0 and svc.served == [(None, False, {1000, 0})]




def test_status_shows_configured_tunnel_without_daemon(cli, svc):
    svc.daemon = False
    d = cli.js("status")[1]["data"]
    assert d["tunnel"]["provider"] and d["tunnel"]["hostname"] and d["tunnel"]["process_running"] is False
