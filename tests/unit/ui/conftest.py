import io
import os
from datetime import datetime, timezone
from pathlib import Path

import pytest

from csb.cli.ui import make_console

NOW = datetime(2025, 1, 1, 12, 0, tzinfo=timezone.utc)
SNAP = Path(__file__).parent / "snapshots"


class Cap(io.StringIO):
    encoding = "utf-8"

    def __init__(self, tty: bool) -> None:
        super().__init__()
        self._tty = tty

    def isatty(self) -> bool:
        return self._tty


@pytest.fixture
def render():
    def go(fn, data, *, width=80, colour=False, env=None):
        buf = Cap(colour)
        ui = make_console(buf, width=width, force_colour=colour, env=env if env is not None else {})
        fn(ui, data, NOW)
        return buf.getvalue()
    return go


@pytest.fixture
def snap():
    def check(name: str, text: str) -> None:
        p = SNAP / f"{name}.txt"
        if os.environ.get("UPDATE_SNAPSHOTS") == "1" or not p.exists():
            SNAP.mkdir(exist_ok=True)
            p.write_text(text)
            if os.environ.get("UPDATE_SNAPSHOTS") != "1":
                pytest.skip(f"snapshot {name} created; review and commit")
            return
        assert p.read_text() == text
    return check
