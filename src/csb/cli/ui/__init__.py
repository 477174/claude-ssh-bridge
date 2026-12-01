"""Presentation layer (H13). Renderers take (ui, data, now) and never raise/exit."""
from __future__ import annotations

from collections.abc import Callable
from datetime import datetime
from typing import Any

from csb.cli.ui.console import Ui, make_console
from csb.cli.ui.hints import hint_for
from csb.cli.ui.panels import draw_error
from csb.cli.ui.render_approvals import plain_request_text, render_approval, render_pending
from csb.cli.ui.render_doctor import render_doctor
from csb.cli.ui.render_generic import render_generic
from csb.cli.ui.render_sessions import render_clients, render_sessions
from csb.cli.ui.render_status import render_status

Renderer = Callable[[Ui, Any, datetime], None]
RENDERERS: dict[str, Renderer] = {"status": render_status, "doctor": render_doctor, "sessions": render_sessions,
                                  "clients": render_clients, "approval": render_approval, "pending": render_pending}


def render_failure(ui: Ui, code: str, message: str) -> None:
    draw_error(ui, f"error[{code}]: {message}", hint_for(code))


__all__ = ["RENDERERS", "Ui", "hint_for", "make_console", "plain_request_text", "render_failure", "render_generic"]
