"""Fallback for legacy `text` output."""
from __future__ import annotations

from csb.cli.ui.console import Ui
from csb.cli.ui.panels import draw_lines


def render_generic(ui: Ui, text: str) -> None:
    draw_lines(ui, text.rstrip("\n").splitlines())
