"""Section model + drawing: Rich panel when fancy, greppable `key: value` lines when plain."""
from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field

from rich.markup import escape  # noqa: F401  (re-export for callers)
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from csb.cli.ui.console import Ui
from csb.cli.ui.theme import STYLES


@dataclass
class Row:
    key: str
    value: str
    level: str = "info"  # ok | warn | fail | info | dim
    mark: bool = False  # prefix with level symbol


@dataclass
class Section:
    title: str
    rows: list[Row] = field(default_factory=list)
    empty: str | None = None  # collapse to one dim line when no rows


def _val(ui: Ui, r: Row) -> str:
    return f"{ui.symbols.of(r.level)} {r.value}" if r.mark else r.value


def draw_section(ui: Ui, s: Section) -> None:
    c = ui.console
    if not s.rows:
        c.print(Text(f"{s.title}: {s.empty or 'none'}", style=STYLES["dim"] if ui.fancy else ""))
        return
    if not ui.fancy:
        c.print(f"[{s.title}]")
        for r in s.rows:
            c.print(f"{r.key}: {_val(ui, r)}" if r.key else _val(ui, r))
        return
    t = Table.grid(padding=(0, 1))
    t.add_column(style="bold", no_wrap=True)
    t.add_column(overflow="fold")
    for r in s.rows:
        t.add_row(r.key, Text(_val(ui, r), style=STYLES.get(r.level, "")))
    c.print(Panel(t, title=s.title, title_align="left", box=ui.box, expand=True))


def draw_error(ui: Ui, message: str, hint: str | None) -> None:
    c = ui.console
    c.print(Text(f"{ui.symbols.fail} {message}", style=STYLES["fail"] if ui.fancy else ""))
    if hint:
        c.print(Text(f"next: {hint}", style=STYLES["info"] if ui.fancy else ""))


def draw_lines(ui: Ui, lines: Sequence[str]) -> None:
    for ln in lines:
        ui.console.print(Text(ln))
