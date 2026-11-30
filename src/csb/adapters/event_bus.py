"""In-process event bus: sequential delivery in subscription order; a failing handler is logged, never propagated."""
from __future__ import annotations

import logging

from csb.events import Event
from csb.ports import Handler

log = logging.getLogger("csb.bus")


class InProcessEventBus:
    def __init__(self) -> None:
        self._handlers: dict[type[Event], list[Handler]] = {}

    def subscribe(self, event_type: type[Event], handler: Handler) -> None:
        self._handlers.setdefault(event_type, []).append(handler)

    async def publish(self, event: Event) -> None:
        for h in list(self._handlers.get(type(event), ())):
            try:
                await h(event)
            except Exception:  # noqa: BLE001 - isolation is the contract
                log.exception("subscriber failed for %s", type(event).__name__)
