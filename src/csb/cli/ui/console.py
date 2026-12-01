"""Console factory. Colour/box only when explicitly forced or stdout is a TTY and not NO_COLOR."""
from __future__ import annotations

import os
import shutil
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from typing import IO

from rich import box
from rich.console import Console

from csb.cli.ui.theme import ASCII, UNICODE, Symbols

MIN_WIDTH = 60
DEFAULT_WIDTH = 80


@dataclass
class Ui:
    console: Console
    fancy: bool  # colour + box drawing
    symbols: Symbols
    box: box.Box

    @property
    def width(self) -> int:
        return int(self.console.width)


def _fancy(stream: IO[str], force: bool | None, env: Mapping[str, str]) -> bool:
    if force is not None:
        return force
    mode = env.get("CSB_COLOR", "").lower()
    if mode == "always":
        return True
    if mode == "never" or env.get("NO_COLOR") is not None and env.get("NO_COLOR") != "":
        return False
    return bool(getattr(stream, "isatty", lambda: False)())


def make_console(stream: IO[str] | None = None, width: int | None = None, force_colour: bool | None = None,
                 env: Mapping[str, str] | None = None) -> Ui:
    stream = stream or sys.stdout
    env = os.environ if env is None else env
    fancy = _fancy(stream, force_colour, env)
    enc = (getattr(stream, "encoding", None) or "ascii").lower().replace("-", "")
    utf8 = enc == "utf8"
    w = max(MIN_WIDTH, width if width is not None else (shutil.get_terminal_size((DEFAULT_WIDTH, 24)).columns if fancy else DEFAULT_WIDTH))
    con = Console(file=stream, width=w, force_terminal=fancy, no_color=not fancy, color_system="standard" if fancy else None,
                  highlight=False, emoji=False, markup=False, legacy_windows=False, soft_wrap=not fancy)
    return Ui(con, fancy, UNICODE if (fancy and utf8) else ASCII, box.ROUNDED if (fancy and utf8) else box.ASCII)
