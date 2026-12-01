"""`csb setup` rendering: checklist rows, progress lines, summary + next-steps panels, failure with fix hint."""
from __future__ import annotations

from collections.abc import Sequence

from rich.text import Text

from csb.cli.ui.console import Ui
from csb.cli.ui.panels import Row, Section, draw_error, draw_section
from csb.cli.ui.theme import STYLES
from csb.ports import StepState

_LEVEL = {"done": "ok", "pending": "info", "blocked": "fail"}
_MARK = {"done": "done", "pending": "pending", "blocked": "blocked"}
NEXT_STEPS = ("sudo csb on", "sudo csb off", "csb status", "csb sessions", "sudo csb panic")


def _row_sym(ui: Ui, status: str) -> str:
    return {"done": ui.symbols.ok, "pending": ui.symbols.fail, "blocked": ui.symbols.warn}[status]


def step_line(ui: Ui, title: str, st: StepState, *, changed: bool | None = None) -> None:
    extra = "" if changed is None else (" (changed)" if changed else " (unchanged)")
    detail = f" - {st.detail}" if st.detail else ""
    lvl = {"done": "ok", "pending": "fail", "blocked": "warn"}[st.status]
    ui.console.print(Text(f"{_row_sym(ui, st.status)} {title}: {_MARK[st.status]}{extra}{detail}", style=STYLES[lvl] if ui.fancy else ""))
    if st.status == "blocked" and st.fix_hint:
        ui.console.print(Text(f"  fix: {st.fix_hint}"))


def event_line(ui: Ui, ev: object) -> None:
    """Progress line from SetupStepCompleted/SetupStepFailed (one per step)."""
    step = str(getattr(ev, "step", "?"))
    if hasattr(ev, "changed"):
        step_line(ui, step, StepState("done", f"{getattr(ev, 'duration_ms', 0)} ms"), changed=bool(ev.changed))
    else:
        step_line(ui, step, StepState("blocked", f"{getattr(ev, 'code', '')}: {getattr(ev, 'message', '')}"))


def render_checklist(ui: Ui, rows: Sequence[tuple[str, str, StepState]]) -> None:
    for _id, title, st in rows:
        step_line(ui, title, st)


def render_running(ui: Ui, title: str) -> None:
    ui.console.print(Text(f"{ui.symbols.arrow} {title} ...", style=STYLES["dim"] if ui.fancy else ""))


def render_summary(ui: Ui, done: Sequence[tuple[str, bool]], connector_url: str | None = None) -> None:
    rows = [Row(t, "changed" if ch else "already done", "ok", mark=True) for t, ch in done]
    if connector_url:
        rows.append(Row("connector", connector_url, "info"))
    draw_section(ui, Section("Setup complete", rows, empty="nothing to do"))
    draw_section(ui, Section("Next (daily commands)", [Row(c, "", "info") for c in NEXT_STEPS]))


def render_setup_failure(ui: Ui, step: str, code: str, message: str, fix_hint: str | None) -> None:
    draw_error(ui, f"setup step '{step}' failed [{code}]: {message}", fix_hint)


def render_not_root(ui: Ui, cmd: str) -> None:
    draw_error(ui, "csb setup must run as root (it creates the service user, /opt/csb, the daemon and the executor units)", f"run: {cmd}")


def render_migration(ui: Ui, lines: Sequence[str], *, dry_run: bool = False) -> None:
    draw_section(ui, Section("Old installation (dry run: nothing changed)" if dry_run else "Old installation cleaned", [Row(ln, "", "info") for ln in lines],
                             empty="nothing found"))
