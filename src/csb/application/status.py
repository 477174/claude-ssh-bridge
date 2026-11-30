"""Status use case + event-fed status cache and metrics counters (consumers of command/bridge events)."""
from __future__ import annotations

from collections import Counter, deque
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from typing import Any

from csb.errors import CsbError
from csb.events import (
    BridgeDisabled,
    BridgeEnabled,
    CommandCompleted,
    CommandFailed,
    CommandRequested,
    CommandStarted,
    Event,
    PanicTriggered,
)
from csb.ports import AuditSink, TunnelController

from .bridge_state import BridgeStateService
from .common import event_payload

LAST_CALLS = 10


class Metrics:
    """In-process counters keyed by event class name."""

    def __init__(self) -> None:
        self.counts: Counter[str] = Counter()

    async def on_event(self, ev: Event) -> None:
        self.counts[type(ev).__name__] += 1


class StatusCache:
    def __init__(self) -> None:
        self.calls: deque[dict[str, Any]] = deque(maxlen=LAST_CALLS)
        self.last_call: dict[str, Any] | None = None
        self.last_change: dict[str, Any] | None = None

    async def on_command(self, ev: Event) -> None:
        if isinstance(ev, (CommandStarted, CommandCompleted, CommandFailed, CommandRequested)):
            rec = {"type": type(ev).__name__, **event_payload(ev)}
            self.calls.append(rec)
            self.last_call = rec

    async def on_bridge(self, ev: Event) -> None:
        if isinstance(ev, (BridgeEnabled, BridgeDisabled, PanicTriggered)):
            self.last_change = {"type": type(ev).__name__, **event_payload(ev)}


@dataclass(frozen=True, slots=True)
class StatusReport:
    enabled: bool
    panic_locked: bool
    key_revoked: bool
    pending: int
    last_call: dict[str, Any] | None
    last_calls: list[dict[str, Any]] = field(default_factory=list)
    last_change: dict[str, Any] | None = None
    tunnel: dict[str, Any] | None = None
    audit_head: str | None = None
    metrics: dict[str, int] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


class Status:
    def __init__(self, *, state: BridgeStateService, cache: StatusCache, metrics: Metrics, pending: Callable[[], int],
                 tunnel: TunnelController | None = None, audit: AuditSink | None = None,
                 audit_head: Callable[[], str] | None = None) -> None:
        self._state, self._cache, self._metrics, self._pending = state, cache, metrics, pending
        self._tunnel, self._audit, self._head = tunnel, audit, audit_head

    async def get(self) -> StatusReport:
        v = self._state.view()
        tun: dict[str, Any] | None = None
        if self._tunnel is not None:
            try:
                t = await self._tunnel.status()
                tun = {"provider": self._tunnel.provider, **asdict(t)}
            except CsbError as e:
                tun = {"provider": self._tunnel.provider, "error": e.code}
        head = self._head() if self._head else None
        return StatusReport(v.enabled, v.panic_locked, v.key_revoked, self._pending(), self._cache.last_call,
                            list(self._cache.calls), self._cache.last_change, tun, head, dict(self._metrics.counts))

    def brief(self) -> dict[str, Any]:
        """What the `bridge_status` MCP tool returns (no tunnel/audit internals)."""
        v = self._state.view()
        return {"enabled": v.enabled, "panic_locked": v.panic_locked, "pending": self._pending(),
                "last_call": self._cache.last_call}
