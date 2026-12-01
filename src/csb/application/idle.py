"""Idle auto-off: no execute/poll for bridge.idle_auto_off_minutes (pending approvals count as activity) => same disable use case as `csb off`, then the vault is locked ('idle')."""
from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable

from csb.domain.idle import idle_elapsed_s, idle_expired
from csb.events import BridgeEnabled
from csb.ports import Clock

from .bridge_state import BridgeStateService

log = logging.getLogger("csb.idle")
CHECK_INTERVAL_S = 30.0  # default evaluation period of the loop
LOG_FRACTION = 0.5


class IdleMonitor:
    """Only `ExecuteCommand.execute/poll` (and BridgeEnabled) call `touch()`; status/list_aliases never do (H5)."""

    def __init__(self, *, idle_minutes: int, clock: Clock, state: BridgeStateService,
                 pending_count: Callable[[], int], disable: Callable[[str], Awaitable[object]],
                 lock: Callable[[str], object] | None = None, check_interval_s: float = CHECK_INTERVAL_S) -> None:
        self._min, self._clock, self._state, self._pending, self._disable = idle_minutes, clock, state, pending_count, disable
        self._lock, self._interval = lock, check_interval_s
        self._last_mono, self._last_wall = clock.monotonic(), clock.now().timestamp()

    def touch(self) -> None:
        self._last_mono, self._last_wall = self._clock.monotonic(), self._clock.now().timestamp()

    def elapsed_s(self) -> float:
        return idle_elapsed_s(self._last_mono, self._clock.monotonic(), self._last_wall, self._clock.now().timestamp())

    def info(self) -> dict[str, float | int]:
        """For `csb status`: idle: <elapsed>/<limit> min."""
        return {"elapsed_min": round(self.elapsed_s() / 60, 1), "limit_min": self._min}

    async def on_enabled(self, _: BridgeEnabled) -> None:  # consumer of BridgeEnabled: the idle window restarts
        self.touch()

    async def check(self) -> bool:
        """One evaluation; True when the bridge was switched off."""
        if not self._state.view().enabled or self._min <= 0:
            return False
        el, pending = self.elapsed_s(), self._pending()
        if el > LOG_FRACTION * self._min * 60:
            log.info("idle check: %.0fs/%ds pending=%d", el, self._min * 60, pending)
        if idle_expired(0.0, el, self._min, pending):
            log.warning("idle for %d min: switching bridge off", self._min)
            try:
                await self._disable("idle")
            finally:
                if self._lock is not None:  # H14: idle off also locks the vault (agent/credential teardown is the callable's job)
                    self._lock("idle")
            return True
        return False

    async def run(self) -> None:
        while True:
            await self._clock.sleep(self._interval)
            try:
                await self.check()
            except Exception:
                log.exception("idle check failed")
