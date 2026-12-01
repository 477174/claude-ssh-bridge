"""`csb doctor` grouped by area + summary footer."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from rich.text import Text

from csb.cli.ui.console import Ui
from csb.cli.ui.hints import hint_for
from csb.cli.ui.panels import Row, Section, draw_section
from csb.cli.ui.theme import LEVEL_OF_STATUS, STYLES

AREAS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Config", ("config", "server", "perm")), ("Bridge", ("state", "control", "idle", "vault", "ticket", "security")),
    ("Auth/TOTP", ("auth", "totp", "oauth", "public")), ("Tunnel", ("tunnel", "cloudflared", "egress")),
    ("Targets/gate", ("ssh", "gate", "target", "alias", "key", "hostkey")), ("Audit", ("audit",)),
    ("Host/WSL/unit", ("service", "wsl", "unit", "mnt", "root", "host", "fs")), ("Version", ("version",)))


def area_of(name: str) -> str:
    head = name.split(".")[0]
    for area, prefixes in AREAS:
        if head in prefixes:
            return area
    return "Other"


def _hint(name: str, detail: str) -> str | None:
    return hint_for(name) or (hint_for("gate_version!=2") if name.startswith("gate") and "version" in detail else None)


def render_doctor(ui: Ui, d: dict[str, Any], now: datetime | None = None) -> None:
    checks = d.get("checks", [])
    groups: dict[str, list[Row]] = {}
    for c in checks:
        lvl = LEVEL_OF_STATUS.get(c["status"], "info")
        rows = groups.setdefault(area_of(c["name"]), [])
        rows.append(Row(c["name"], f"{c.get('detail', '')}".strip() or c["status"].lower(), lvl, mark=True))
        h = _hint(c["name"], c.get("detail", "")) if lvl != "ok" else None
        if h:
            rows.append(Row("", f"{ui.symbols.arrow} next: {h}", "dim"))
    for area in [a for a, _ in AREAS] + ["Other"]:
        if area in groups:
            draw_section(ui, Section(area, groups[area]))
    s = d.get("summary", {})
    overall = "fail" if s.get("fail") or not s.get("ok", True) else ("warn" if s.get("warn") else "ok")
    line = f"{s.get('pass', 0)} ok · {s.get('warn', 0)} warn · {s.get('fail', 0)} fail" if ui.fancy else \
        f"{s.get('pass', 0)} ok, {s.get('warn', 0)} warn, {s.get('fail', 0)} fail"
    word = {"ok": "HEALTHY", "warn": "DEGRADED", "fail": "FAILING"}[overall]
    ui.console.print(Text(f"{ui.symbols.of(overall)} {line}  {word}", style=STYLES[overall] if ui.fancy else ""))
