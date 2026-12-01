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
    "PANIC": ("PANIC", "bold white on red")}
LEVEL_OF_STATUS = {"PASS": "ok", "WARN": "warn", "FAIL": "fail"}


def badge_state(data: dict[str, Any]) -> str:
    """PANIC > ON > OFF. ON needs the bridge enabled AND the executor not reported OFF (the executor is the enforcement point)."""
    if data.get("panic_locked"):
        return "PANIC"
    ex = data.get("executor")
    return "ON" if data.get("enabled") and not (isinstance(ex, dict) and ex.get("on") is False) else "OFF"
