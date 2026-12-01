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
    assert badge_state({"enabled": True}) == "ON" and badge_state({}) == "OFF" and badge_state({"panic_locked": True, "enabled": True}) == "PANIC"
    assert badge_state({"enabled": True, "executor": {"on": False}}) == "OFF"  # the executor is the enforcement point
    assert badge_state({"enabled": True, "executor": {"error": "executor_unavailable"}}) == "ON"


def test_h13_status_fits_screen(render):
    assert len(render(RENDERERS["status"], STATUS, colour=True).splitlines()) <= 40


def test_h13_status_pending_before_tunnel(render):
    out = render(RENDERERS["status"], STATUS)
    assert out.index("Pending approvals") < out.index("Tunnel") and "csb approve abcdef12" in out


def test_h13_doctor_summary_counts(render):
    out = render(RENDERERS["doctor"], DOCTOR)
    assert "3 ok, 1 warn, 2 fail" in out and "next: csb config apply" in out
    assert out.index("[Config]") < out.index("[Executor]") < out.index("[Tunnel]") < out.index("[Aliases]") < out.index("[Audit]")
    assert "ssh <alias> once as the owner" in out  # hint for failing ssh.<alias> checks
    assert area_of("executor.state") == "Executor" and area_of("ssh.web-1") == "Aliases"
    assert area_of("service.user") == "Host/WSL/unit"


def test_h13_approval_escapes_and_never_truncates(render):
    out = render(RENDERERS["approval"], APPROVAL, width=60)
    assert "\\n" in out and "\\u00e9" in out and "csb approve abcdef123456" in out
    assert "\x00" not in out and "a;b\nc" not in out
    t = plain_request_text(APPROVAL, NOW)
    assert "class: EXEC" in t and "target: web-1\n" in t and "expiry: expires in 5m" in t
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
    assert HINTS["executor_unavailable"] and HINTS["bridge_disabled"] == "sudo csb on" and HINTS["migration_failed"]
    assert HINTS["host_key_mismatch"].count("<alias>") == 1 and HINTS["panic_locked"] == "sudo csb on --clear-panic"
    assert not {"bridge_locked", "unlock_failed", "weak_passphrase", "egress_mismatch", "ticket_error", "consent_not_found"} & set(HINTS)


def test_h13_no_secret_rendered(render):
    canary = "CANARY-s3cr3t-TOTP-123456"
    for kind, data in (("status", {**STATUS, "auth": {"provider": "builtin", "totp_confirmed": True}}),
                       ("sessions", SESSIONS), ("doctor", DOCTOR)):
        assert canary not in render(RENDERERS[kind], data)


def test_status_shows_executor_state_and_daemon_hint(render):
    out = render(RENDERERS["status"], STATUS)
    assert "executor" in out and "ON since 2h ago" in out and "approval" in out and "writes" in out
    off = render(RENDERERS["status"], {**STATUS, "executor": {"on": False}})
    assert "executor" in off and "OFF" in off
    err = render(RENDERERS["status"], {**STATUS, "executor": {"error": "executor_unavailable"}})
    assert "unreachable (executor_unavailable)" in err
    assert "not running" in render(RENDERERS["status"], {**STATUS, "daemon": False})


def test_status_next_hint_for_totp(render):
    base = {**STATUS, "enabled": True}
    auth = {"provider": "builtin", "totp_confirmed": False, "totp_enrolled": False}
    out = lambda **kw: render(RENDERERS["status"], {**base, **kw})
    assert "csb auth totp enroll" in out(auth=auth)
    assert "csb auth totp confirm" in out(auth={**auth, "totp_enrolled": True})
    assert "csb auth totp" not in out(auth={**auth, "totp_confirmed": True})


def test_status_has_no_removed_concepts(render):
    out = render(RENDERERS["status"], {**STATUS, "vault": "LOCKED", "key_revoked": True, "egress": {"current": "x", "aliases": {}}})
    assert not any(w in out.lower() for w in ("vault", "egress", "passphrase"))
