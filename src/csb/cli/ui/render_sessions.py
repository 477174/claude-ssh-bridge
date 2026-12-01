"""Aligned tables for sessions / clients (ids shortened; full ids stay in --json)."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from csb.cli.ui.console import Ui
from csb.cli.ui.fmt import ago, short_id, until
from csb.cli.ui.panels import Section, draw_section
from csb.cli.ui.tables import draw_table


def _items(d: Any, key: str) -> list[dict[str, Any]]:
    return list(d if isinstance(d, list) else d.get(key, []))


def render_sessions(ui: Ui, d: Any, now: datetime) -> None:
    items = _items(d, "sessions")
    if not items:
        draw_section(ui, Section("Sessions", empty="no grants"))
        return
    draw_table(ui, [(short_id(str(i.get("id") or i.get("grant_id") or "")), str(i.get("client_name") or i.get("client") or "-"), str(i.get("ip") or "-"),
                     ago(i.get("created_at"), now), until(i.get("expires_at"), now)) for i in items],
               ("ID", "CLIENT", "IP", "CREATED", "EXPIRES"))


def render_clients(ui: Ui, d: Any, now: datetime) -> None:
    items = _items(d, "clients")
    if not items:
        draw_section(ui, Section("Clients", empty="none"))
        return
    draw_table(ui, [(short_id(str(i.get("id") or i.get("client_id") or "")), str(i.get("name") or i.get("client_name") or "-"),
                     ago(i.get("created_at"), now), ago(i.get("last_seen") or i.get("last_grant_at"), now)) for i in items], ("ID", "NAME", "REGISTERED", "LAST SEEN"))
