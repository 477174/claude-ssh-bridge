"""Approval prompt/panel. `plain_request_text` is pure and shared with the CLI channel."""
from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime
from typing import Any

from csb.cli.ui.console import Ui
from csb.cli.ui.fmt import argv_line, escape_token, until
from csb.cli.ui.panels import Row, Section, draw_section

DANGEROUS = frozenset({"rm", "sudo", "doas", "su", "-rf", "-fr", "-r", "-f", "/", ">", ">>", "|", ";", "&&", "||", "dd",
                       "mkfs", "chmod", "chown", "eval", "sh", "bash", "-exec", "--force", "--no-preserve-root"})


def is_dangerous(tok: str) -> bool:
    base = tok.rsplit("/", 1)[-1] if tok != "/" else tok
    return base in DANGEROUS or any(c in tok for c in ";&|`$<>\n\r")


def _target(d: dict[str, Any]) -> str:
    if not d.get("host"):
        return str(d.get("alias", "?"))
    user = f"{d['user']}@" if d.get("user") else ""
    return f"{d.get('alias', '?')} ({user}{d['host']})"


def argv_rows(argv: Sequence[str]) -> list[Row]:
    return [Row(f"argv[{i}]", escape_token(t) + ("   <-- !" if is_dangerous(t) else ""), "fail" if is_dangerous(t) else "info")
            for i, t in enumerate(argv)]


def plain_request_text(d: dict[str, Any], now: datetime | None = None) -> str:
    """Secret-free, ANSI-free request description (never truncates argv)."""
    lines = [f"approval {d.get('id', '?')}", f"target: {_target(d)}", f"class: {str(d.get('class', '?')).upper()}"]
    if d.get("reason"):
        lines.append(f"reason: {escape_token(str(d['reason']))}")
    lines.append(f"command: {argv_line(d.get('argv') or [])}")
    if d.get("caller") or d.get("ip"):
        lines.append(f"caller: {escape_token(str(d.get('caller', '?')))} ip={d.get('ip', '?')}")
    if now is not None and d.get("expires_at"):
        lines.append(f"expiry: {until(d['expires_at'], now)}")
    lines.append(f"approve: csb approve {d.get('id', '<id>')}   deny: csb deny {d.get('id', '<id>')}")
    return "\n".join(lines)


def render_approval(ui: Ui, d: dict[str, Any], now: datetime) -> None:
    cls = str(d.get("class", "?")).upper()
    rows = [Row("target", _target(d)), Row("class", cls, "warn" if cls == "EXEC" else "ok")]
    if d.get("reason"):
        rows.append(Row("reason", escape_token(str(d["reason"]))))
    rows += argv_rows(d.get("argv") or [])
    rows.append(Row("command", argv_line(d.get("argv") or []), "key"))
    if d.get("caller") or d.get("ip"):
        rows.append(Row("caller", f"{escape_token(str(d.get('caller', '?')))} ip={d.get('ip', '?')}"))
    if d.get("expires_at"):
        rows.append(Row("expiry", until(d["expires_at"], now), "warn"))
    rows.append(Row("decide", f"csb approve {d.get('id', '<id>')}  |  csb deny {d.get('id', '<id>')}", "dim"))
    draw_section(ui, Section(f"Approval {d.get('id', '')}", rows))


def render_pending(ui: Ui, d: Any, now: datetime) -> None:
    items = d if isinstance(d, list) else d.get("pending", [])
    if not items:
        draw_section(ui, Section("Pending approvals", empty="none"))
    for it in items:
        render_approval(ui, it, now)
