"""Pure token bucket; time is injected (monotonic seconds)."""
from __future__ import annotations


class TokenBucket:
    def __init__(self, per_min: int, now: float) -> None:
        if per_min < 1:
            raise ValueError("per_min must be >= 1")
        self._cap = float(per_min)
        self._rate = per_min / 60.0
        self._tokens = self._cap
        self._last = now

    def allow(self, now: float) -> bool:
        elapsed = max(0.0, now - self._last)
        self._last = max(self._last, now)
        self._tokens = min(self._cap, self._tokens + elapsed * self._rate)
        if self._tokens >= 1.0:
            self._tokens -= 1.0
            return True
        return False
