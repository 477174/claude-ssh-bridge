"""Aligned tables; plain mode = same column alignment with two-space gaps, no borders."""
from __future__ import annotations

from collections.abc import Sequence

from rich.table import Table
from rich.text import Text

from csb.cli.ui.console import Ui


def plain_table(rows: Sequence[Sequence[str]], header: Sequence[str]) -> str:
    allrows = [list(header), *[[str(c) for c in r] for r in rows]]
    w = [max(len(r[i]) for r in allrows) for i in range(len(header))]
    return "\n".join("  ".join(c.ljust(w[i]) for i, c in enumerate(r)).rstrip() for r in allrows)


def draw_table(ui: Ui, rows: Sequence[Sequence[str]], header: Sequence[str]) -> None:
    if not ui.fancy:
        for ln in plain_table(rows, header).splitlines():
            ui.console.print(Text(ln))
        return
    t = Table(box=ui.box, header_style="bold", expand=False)
    for h in header:
        t.add_column(h, overflow="fold")
    for r in rows:
        t.add_row(*[Text(str(c)) for c in r])
    ui.console.print(t)


def render_table(ui: Ui, rows: Sequence[Sequence[str]], header: Sequence[str]) -> str:
    """Return the rendered table as a string (for State.table callers that echo it)."""
    if not ui.fancy:
        return plain_table(rows, header)
    with ui.console.capture() as cap:
        draw_table(ui, rows, header)
    return str(cap.get()).rstrip("\n")
