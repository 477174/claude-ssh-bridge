"""Idle auto-off: no tool call for bridge.idle_auto_off_minutes (pending approvals count as activity) => same disable use case as `csb off`."""
from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable

from csb.domain.idle import idle_expired
from csb.events import BridgeEnabled
from csb.ports import Clock

from .bridge_state import BridgeStateService

log = logging.getLogger("csb.idle")
CHECK_INTERVAL_S = 30.0  # evaluation period of the loop (<= 30 s)


class IdleMonitor:
    def __init__(self, *, idle_minutes: int, clock: Clock, state: BridgeStateService,
                 pending_count: Callable[[], int], disable: Callable[[str], Awaitable[object]]) -> None:
        self._min, self._clock, self._state, self._pending, self._disable = idle_minutes, clock, state, pending_count, disable
        self._last = clock.monotonic()

    def touch(self) -> None:
        self._last = self._clock.monotonic()

    async def on_enabled(self, _: BridgeEnabled) -> None:  # consumer of BridgeEnabled: the idle window restarts
        self.touch()

    async def check(self) -> bool:
        """One evaluation; True when the bridge was switched off."""
        if not self._state.view().enabled:
            return False
        if idle_expired(self._last, self._clock.monotonic(), self._min, self._pending()):
            log.warning("idle for %d min: switching bridge off", self._min)
            await self._disable("idle")
            return True
        return False

    async def run(self) -> None:
        while True:
            await self._clock.sleep(CHECK_INTERVAL_S)
            try:
                await self.check()
            except Exception:  # noqa: BLE001 - keep the loop alive
                log.exception("idle check failed")
