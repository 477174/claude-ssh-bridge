import re

import pytest

from csb import errors
from csb.cli.ui import RENDERERS, make_console
from csb.cli.ui.fmt import ago, escape_token, human_seconds, until
from csb.cli.ui.hints import HINTS
from csb.cli.ui.render_approvals import plain_request_text
from csb.cli.ui.render_doctor import area_of
from csb.cli.ui.theme import badge_state

from .conftest import NOW, Cap
from .data import APPROVAL, DOCTOR, SESSIONS, STATUS

ANSI = re.compile(r"\x1b\[")


@pytest.mark.parametrize("kind,data", [("status", STATUS), ("doctor", DOCTOR), ("approval", APPROVAL), ("sessions", SESSIONS)])
@pytest.mark.parametrize("colour", [False, True])
def test_h13_snapshots(render, snap, kind, data, colour):
    for w in (80, 60):
        out = render(RENDERERS[kind], data, width=w, colour=colour)
        assert bool(ANSI.search(out)) is colour
        snap(f"h13_{kind}_{'colour' if colour else 'plain'}_{w}", out)


def test_h13_status_empty(render, snap):
    snap("h13_status_empty", render(RENDERERS["status"], {}))


def test_h13_status_panic(render):
    out = render(RENDERERS["status"], {**STATUS, "panic_locked": True, "enabled": False})
    assert "PANIC" in out and "csb on --clear-panic" in out
    assert badge_state({"locked": True, "enabled": True}) == "LOCKED"
    assert badge_state({"enabled": True}) == "ON" and badge_state({}) == "OFF"


def test_h13_status_fits_screen(render):
    assert len(render(RENDERERS["status"], STATUS, colour=True).splitlines()) <= 40


def test_h13_status_pending_before_tunnel(render):
    out = render(RENDERERS["status"], STATUS)
    assert out.index("Pending approvals") < out.index("Tunnel") and "csb approve abcdef12" in out


def test_h13_doctor_summary_counts(render):
    out = render(RENDERERS["doctor"], DOCTOR)
    assert "2 ok, 1 warn, 1 fail" in out and "next: csb config accept" in out
    assert out.index("[Config]") < out.index("[Tunnel]") < out.index("[Audit]")
    assert area_of("service.user") == "Host/WSL/unit"


def test_h13_approval_escapes_and_never_truncates(render):
    out = render(RENDERERS["approval"], APPROVAL, width=60)
    assert "\\n" in out and "\\u00e9" in out and "csb approve abcdef123456" in out
    assert "\x00" not in out and "a;b\nc" not in out
    t = plain_request_text(APPROVAL, NOW)
    assert "class: EXEC" in t and "web-1 (ops@203.0.113.5)" in t and "expiry: expires in 5m" in t
    assert not ANSI.search(t) and "a;b\nc" not in t


def test_h13_no_color_env(render):
    buf = Cap(True)
    assert not make_console(buf, env={"NO_COLOR": "1"}).fancy
    assert make_console(buf, env={"CSB_COLOR": "always"}).fancy
    assert not make_console(buf, env={"CSB_COLOR": "never"}).fancy
    assert make_console(buf, env={}).fancy


def test_h13_non_tty_plain(render):
    out = render(RENDERERS["status"], STATUS)
    assert not ANSI.search(out) and not any(c in out for c in "│─╭╮✔✖⚠●") and "state: [ok] ON" in out


def test_h13_ascii_fallback():
    buf = Cap(True)
    buf.encoding = "ascii"
    ui = make_console(buf, force_colour=True, env={})
    assert ui.symbols.ok == "[ok]"


def test_h13_min_width():
    assert make_console(Cap(False), width=20, env={}).width == 60


def test_h13_humanize():
    assert human_seconds(45) == "45s" and human_seconds(720) == "12m" and human_seconds(3 * 3600) == "3h"
    assert ago("2025-01-01T09:00:00+00:00", NOW) == "3h ago" and ago(None, NOW) == "never"
    assert until("2025-01-01T12:12:00+00:00", NOW) == "expires in 12m" and until("2024-01-01T00:00:00Z", NOW) == "expired"
    assert escape_token("a\x1b[0m") == "a\\x1b[0m"


def test_h13_hints_cover_all_error_codes():
    codes = {c.code for c in vars(errors).values() if isinstance(c, type) and issubclass(c, errors.CsbError)}
    assert codes <= set(HINTS), codes - set(HINTS)
    assert HINTS["bridge_locked"] == "csb on" and HINTS["unlock_failed"] and HINTS["weak_passphrase"]
    assert HINTS["host_key_mismatch"].endswith("<alias>") and HINTS["panic_locked"] == "csb on --clear-panic"


def test_h13_no_secret_rendered(render):
    canary = "CANARY-s3cr3t-TOTP-123456"
    for kind, data in (("status", {**STATUS, "auth": {"provider": "builtin", "totp_confirmed": True}}),
                       ("sessions", SESSIONS), ("doctor", DOCTOR)):
        assert canary not in render(RENDERERS[kind], data)


def test_d4_next_hint_reflects_vault_state(render):
    base = {**STATUS, "enabled": False}
    out = lambda **kw: render(RENDERERS["status"], {**base, **kw})  # noqa: E731
    assert "csb secrets encrypt" in out(locked=True, vault_present=False)
    locked = out(locked=True, vault_present=True)
    assert "csb on" in locked and "csb secrets encrypt" not in locked
    auth = {"provider": "builtin", "totp_confirmed": False, "totp_enrolled": False}
    assert "csb auth totp enroll" in out(locked=False, enabled=True, auth=auth)
    assert "csb auth totp confirm" in out(locked=False, enabled=True, auth={**auth, "totp_enrolled": True})
    done = out(locked=False, enabled=True, auth={**auth, "totp_confirmed": True})
    assert "csb auth totp" not in done


def test_d3_status_shows_egress_reason(render):
    out = render(RENDERERS["status"], {**STATUS, "egress": {"current": "unknown", "reason": "dns failure", "aliases": {}}})
    assert "unknown: dns failure" in out
