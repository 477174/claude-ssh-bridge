"""`csb status` one-screen dashboard from the status data dict (all fields optional)."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from rich.text import Text

from csb.cli.ui.console import Ui
from csb.cli.ui.fmt import ago, argv_line, human_seconds, short_id, until
from csb.cli.ui.panels import Row, Section, draw_section
from csb.cli.ui.theme import BADGES, STYLES, badge_state

TOP_EVENTS = 5


def _bridge(ui: Ui, d: dict[str, Any], now: datetime) -> Section:
    b = badge_state(d)
    level = {"ON": "ok", "OFF": "dim", "LOCKED": "warn", "PANIC": "fail"}[b]
    rows = [Row("state", BADGES[b][0], level, mark=True)]
    if d.get("idle_limit_s") is not None:
        rows.append(Row("idle", f"{human_seconds(d.get('idle_elapsed_s', 0))}/{human_seconds(d['idle_limit_s'])}"))
    if d.get("uptime_s") is not None:
        rows.append(Row("uptime", human_seconds(d["uptime_s"])))
    lc = d.get("last_call")
    rows.append(Row("last call", ago(lc.get("ts") or lc.get("at"), now) if isinstance(lc, dict) else "never"))
    if d.get("key_revoked"):
        rows.append(Row("key", "revoked", "fail", mark=True))
    if b == "PANIC":
        rows.append(Row("next", "csb on --clear-panic", "warn"))
    elif b == "LOCKED":
        rows.append(Row("next", "csb on  (first run sets your passphrase)" if d.get("vault_present") is False else "csb on  (passphrase)", "warn"))
    elif b == "ON" and (a := d.get("auth") or {}).get("provider") == "builtin" and a.get("totp_confirmed") is False:
        rows.append(Row("next", "csb auth totp confirm <code>" if a.get("totp_enrolled") else "csb auth totp enroll", "warn"))
    return Section("Bridge", rows)


def _tunnel(d: dict[str, Any]) -> Section:
    t = d.get("tunnel")
    if not t:
        return Section("Tunnel", empty="not configured")
    rows = [Row(k, str(t[k])) for k in ("provider", "hostname") if t.get(k)]
    if t.get("version"):
        rows.append(Row("cloudflared", f"{t['version']} (min {t.get('min_version', '?')})"))
    for k, lab in (("connector_up", "connector"), ("process_running", "process")):
        if k in t:
            rows.append(Row(lab, "up" if t[k] else "down", "ok" if t[k] else "warn", mark=True))
    if t.get("credential"):
        rows.append(Row("credential", str(t["credential"]), "ok" if t["credential"] == "present" else "warn", mark=True))
    return Section("Tunnel", rows, empty="no data")


def _auth(d: dict[str, Any], now: datetime) -> Section:
    a = d.get("auth")
    if not a:
        return Section("Auth", empty="no data")
    rows = [Row("provider", str(a.get("provider", "?")))]
    if "totp_confirmed" in a:
        rows.append(Row("totp", "confirmed" if a["totp_confirmed"] else "NOT confirmed", "ok" if a["totp_confirmed"] else "fail", mark=True))
    if a.get("lockout_until"):
        rows.append(Row("lockout", f"active, {until(a['lockout_until'], now)}", "fail", mark=True))
    return Section("Auth", rows)


def _sessions(d: dict[str, Any], now: datetime) -> Section:
    s = d.get("sessions")
    if not s:
        return Section("Sessions", empty="no grants")
    rows = [Row("grants", str(s.get("count", 0)))]
    if s.get("newest"):
        rows.append(Row("newest", ago(s["newest"], now)))
    if s.get("expiring_soon"):
        rows.append(Row("expiring", f"{s['expiring_soon']} soon", "warn", mark=True))
    return Section("Sessions", rows)


def _pending(d: dict[str, Any], now: datetime) -> Section:
    rows: list[Row] = []
    for p in d.get("pending_approvals") or []:
        rows.append(Row(short_id(str(p.get("id", ""))), f"{p.get('alias', '?')}@{p.get('host', '?')}  {until(p.get('expires_at'), now)}", "warn"))
        rows.append(Row("", argv_line(p.get("argv") or []), "key"))
        rows.append(Row("", f"csb approve {short_id(str(p.get('id', '')))} | csb deny {short_id(str(p.get('id', '')))}", "dim"))
    return Section("Pending approvals", rows, empty="none")


def _security(d: dict[str, Any]) -> Section:
    sec = d.get("security") or {}
    ev = sorted((sec.get("events") or {}).items(), key=lambda kv: (-kv[1], kv[0]))[:TOP_EVENTS]
    rows = [Row(k, str(v), "warn") for k, v in ev]
    if rows and sec.get("window"):
        rows.insert(0, Row("window", str(sec["window"])))
    return Section("Security events", rows, empty="none")


def _egress(d: dict[str, Any]) -> Section:
    e = d.get("egress")
    if not e:
        return Section("Egress", empty="no data")
    cur = str(e.get("current", "?"))
    rows = [Row("current ip", f"{cur}: {e['reason']}" if e.get("reason") else cur)]
    for alias, ok in sorted((e.get("aliases") or {}).items()):
        rows.append(Row(alias, "from= match" if ok else "from= MISMATCH", "ok" if ok else "fail", mark=True))
    return Section("Egress", rows)


def render_status(ui: Ui, d: dict[str, Any], now: datetime) -> None:
    secs = [_bridge(ui, d, now), _pending(d, now), _security(d), _tunnel(d), _auth(d, now), _sessions(d, now), _egress(d)]
    secs[1:3] = sorted(secs[1:3], key=lambda s: not s.rows)  # urgent non-empty first
    for s in secs:
        draw_section(ui, s)
    if ui.fancy:
        b = badge_state(d)
        ui.console.print(Text(f" {BADGES[b][0]} ", style=BADGES[b][1]), Text(" csb", style=STYLES["dim"]))
