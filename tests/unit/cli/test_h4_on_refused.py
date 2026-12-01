from __future__ import annotations


def test_h4_on_refused_after_panic_until_rotate(cli, svc):
    svc.store_obj.write_state({"enabled": False, "panic_locked": True, "tunnel_credential_destroyed": True})
    code, out = cli.js("on", "--clear-panic")
    assert code != 0 and "rotate-credential" in str(out)
    assert svc.store_obj.read_state()["enabled"] is False
    svc.store_obj.write_state({"enabled": False, "panic_locked": False})
    assert cli.js("on")[0] == 0
