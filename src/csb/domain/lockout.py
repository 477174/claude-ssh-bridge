"""Exponential login lockout. Pure; `state` is any frozen dataclass with key/failures/level/locked_until (ports.LockoutState)."""
from __future__ import annotations

import math
from dataclasses import replace
from datetime import datetime, timedelta
from typing import Any, TypeVar

S = TypeVar("S")


def retry_after(state: Any, now: datetime) -> int | None:
    lu = state.locked_until
    return max(1, math.ceil((lu - now).total_seconds())) if lu is not None and lu > now else None


def register_failure[S](state: S, now: datetime, *, max_failures: int, window_s: int, base_s: int, max_s: int) -> tuple[S, bool]:
    level = state.level  # type: ignore[attr-defined]
    lu = state.locked_until  # type: ignore[attr-defined]
    if level and lu is not None and now - lu >= timedelta(seconds=max_s):
        level = 0  # quiet for max_s since the last lock ended
    cutoff = now - timedelta(seconds=window_s)
    failures = (*(f for f in state.failures if f > cutoff), now)  # type: ignore[attr-defined]
    if len(failures) >= max_failures:
        level += 1
        secs = min(base_s * 2 ** min(level - 1, 40), max_s)
        return replace(state, failures=(), level=level, locked_until=now + timedelta(seconds=secs)), True  # type: ignore[type-var]
    return replace(state, failures=failures, level=level), False  # type: ignore[type-var]


def register_success[S](state: S) -> S:
    return replace(state, failures=(), level=0, locked_until=None)  # type: ignore[type-var]
