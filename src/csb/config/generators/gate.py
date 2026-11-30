"""csb-gate script (resource) + gate.conf rendering."""
from __future__ import annotations

from collections.abc import Sequence
from importlib.resources import files
from typing import Literal

from csb.errors import ConfigError


def script() -> str:
    return (files("csb") / "resources" / "csb-gate.sh").read_text(encoding="utf-8")


def render_conf(mode: Literal["enforce", "readonly", "open"], deny: Sequence[str], read: Sequence[str]) -> str:
    for p in (*deny, *read):
        if "\n" in p or "\r" in p or not p.strip():
            raise ConfigError("invalid gate pattern")
    return "\n".join(["# csb-gate policy", f"mode={mode}",
                      *(f"deny={p}" for p in deny), *(f"read={p}" for p in read)]) + "\n"
