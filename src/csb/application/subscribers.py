"""Event wiring: AuditedBus (write-ahead audit), audit/metrics/status-cache subscribers."""
from __future__ import annotations

import logging

from csb.errors import CsbError
from csb.events import (
    AccessDenied,
    ApprovalDenied,
    ApprovalExpired,
    ApprovalGranted,
    ApprovalRequested,
    AuthorizationGranted,
    BridgeDisabled,
    BridgeEnabled,
    CommandClassified,
    CommandCompleted,
    CommandFailed,
    CommandRejected,
    CommandRequested,
    CommandStarted,
    ConfigDriftDetected,
    Event,
    GrantsRevoked,
    LegacyCleaned,
    LoginFailed,
    LoginLockedOut,
    OAuthClientRegistered,
    PanicTriggered,
    RateLimitHit,
    SessionRevoked,
    SetupStepCompleted,
    SetupStepFailed,
    TokenIssued,
    TokenRefreshed,
    TokenReuseDetected,
)
from csb.ports import AuditSink, EventBus, Handler

from .common import event_payload
from .idle import IdleMonitor
from .status import Metrics, StatusCache

log = logging.getLogger("csb.events")
WRITE_AHEAD: tuple[type[Event], ...] = (CommandRequested, ApprovalGranted, CommandStarted)


class AuditedBus:
    """EventBus decorator. For the write-ahead events the audit record is appended (awaited) BEFORE delivery to
    subscribers; if the append fails the publisher gets a CsbError (fail closed). Other events are audited by the
    `on_audit` subscriber (isolated; failure only logged)."""

    def __init__(self, inner: EventBus, audit: AuditSink) -> None:
        self._inner, self._audit = inner, audit
        self._written: set[int] = set()

    def subscribe(self, event_type: type[Event], handler: Handler) -> None:
        self._inner.subscribe(event_type, handler)

    async def publish(self, event: Event) -> None:
        if isinstance(event, WRITE_AHEAD):
            try:
                await self._audit.append(type(event).__name__, event_payload(event))
            except Exception as e:
                log.error("write-ahead audit failed: %s", type(e).__name__)
                raise CsbError("audit write failed; refusing to act") from e
            self._written.add(id(event))
        await self._inner.publish(event)
        self._written.discard(id(event))

    async def on_audit(self, event: Event) -> None:
        if id(event) in self._written:
            return
        await self._audit.append(type(event).__name__, event_payload(event))


def wire(bus: AuditedBus, *, metrics: Metrics, cache: StatusCache, idle: IdleMonitor) -> None:
    """Single place where every event gets its consumers (matrix in docs/STUDY.md §6)."""
    bus.subscribe(CommandRequested, bus.on_audit)
    bus.subscribe(CommandClassified, bus.on_audit)
    bus.subscribe(CommandRejected, bus.on_audit)
    bus.subscribe(ApprovalRequested, bus.on_audit)
    bus.subscribe(ApprovalGranted, bus.on_audit)
    bus.subscribe(ApprovalDenied, bus.on_audit)
    bus.subscribe(ApprovalExpired, bus.on_audit)
    bus.subscribe(CommandStarted, bus.on_audit)
    bus.subscribe(CommandCompleted, bus.on_audit)
    bus.subscribe(CommandFailed, bus.on_audit)
    bus.subscribe(BridgeEnabled, bus.on_audit)
    bus.subscribe(BridgeDisabled, bus.on_audit)
    bus.subscribe(PanicTriggered, bus.on_audit)
    bus.subscribe(AccessDenied, bus.on_audit)
    bus.subscribe(ConfigDriftDetected, bus.on_audit)
    bus.subscribe(RateLimitHit, bus.on_audit)
    bus.subscribe(CommandRequested, metrics.on_event)
    bus.subscribe(AccessDenied, metrics.on_event)
    bus.subscribe(RateLimitHit, metrics.on_event)
    bus.subscribe(CommandStarted, metrics.on_event)
    bus.subscribe(CommandCompleted, metrics.on_event)
    bus.subscribe(CommandFailed, metrics.on_event)
    bus.subscribe(CommandRequested, cache.on_command)
    bus.subscribe(CommandStarted, cache.on_command)
    bus.subscribe(CommandCompleted, cache.on_command)
    bus.subscribe(CommandFailed, cache.on_command)
    bus.subscribe(BridgeEnabled, cache.on_bridge)
    bus.subscribe(BridgeDisabled, cache.on_bridge)
    bus.subscribe(PanicTriggered, cache.on_bridge)
    bus.subscribe(BridgeEnabled, idle.on_enabled)  # type: ignore[arg-type]
    bus.subscribe(OAuthClientRegistered, bus.on_audit)
    bus.subscribe(AuthorizationGranted, bus.on_audit)
    bus.subscribe(TokenIssued, bus.on_audit)
    bus.subscribe(TokenRefreshed, bus.on_audit)
    bus.subscribe(TokenReuseDetected, bus.on_audit)
    bus.subscribe(LoginFailed, bus.on_audit)
    bus.subscribe(LoginLockedOut, bus.on_audit)
    bus.subscribe(SessionRevoked, bus.on_audit)
    bus.subscribe(GrantsRevoked, bus.on_audit)
    bus.subscribe(LegacyCleaned, bus.on_audit)
    bus.subscribe(SetupStepCompleted, bus.on_audit)
    bus.subscribe(SetupStepFailed, bus.on_audit)
