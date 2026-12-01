"""Symbols, styles and state badges. Pure data; no I/O."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

Level = str  # ok | warn | fail | info


@dataclass(frozen=True)
class Symbols:
    ok: str
    fail: str
    warn: str
    dot: str
    arrow: str

    def of(self, level: Level) -> str:
        return {"ok": self.ok, "fail": self.fail, "warn": self.warn}.get(level, self.dot)


UNICODE = Symbols("✔", "✖", "⚠", "●", "→")
ASCII = Symbols("[ok]", "[x]", "[!]", "*", "->")

STYLES: dict[str, str] = {"ok": "green", "warn": "yellow", "fail": "bold red", "info": "cyan", "dim": "dim",
                          "danger": "bold white on red", "key": "bold"}
BADGES: dict[str, tuple[str, str]] = {  # state -> (label, style)
    "ON": ("ON", "bold white on green"), "OFF": ("OFF", "bold white on grey37"),
    "LOCKED": ("LOCKED", "bold black on yellow"), "PANIC": ("PANIC", "bold white on red")}
LEVEL_OF_STATUS = {"PASS": "ok", "WARN": "warn", "FAIL": "fail"}


def badge_state(data: dict[str, Any]) -> str:
    """PANIC > LOCKED > ON > OFF."""
    if data.get("panic_locked"):
        return "PANIC"
    if data.get("locked"):
        return "LOCKED"
    return "ON" if data.get("enabled") else "OFF"
