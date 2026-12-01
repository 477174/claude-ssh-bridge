"""Event wiring: AuditedBus (write-ahead audit), audit/notifier/metrics/status-cache subscribers."""
from __future__ import annotations

import logging
from collections.abc import Sequence

from csb.domain.classification import redact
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
    BridgeLocked,
    BridgeUnlocked,
    CommandClassified,
    CommandCompleted,
    CommandFailed,
    CommandRejected,
    CommandRequested,
    CommandStarted,
    ConfigDriftDetected,
    ConsentDenied,
    ConsentRequested,
    Event,
    InlineApprovalIgnored,
    LoginFailed,
    LoginLockedOut,
    OAuthClientRegistered,
    PanicTriggered,
    RateLimitHit,
    SessionRevoked,
    SetupStepCompleted,
    SetupStepFailed,
    TicketIssued,
    TicketKeyRotated,
    TokenIssued,
    TokenRefreshed,
    TokenReuseDetected,
    UnlockFailed,
)
from csb.ports import AuditSink, Clock, EventBus, Handler, Notification, Notifier

from .common import event_payload
from .idle import IdleMonitor
from .status import Metrics, StatusCache

log = logging.getLogger("csb.events")
WRITE_AHEAD: tuple[type[Event], ...] = (CommandRequested, ApprovalGranted, CommandStarted)
ACCESS_DENIED_NOTIFY_MIN_INTERVAL_S = 60.0
PREVIEW_CHARS = 80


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


class NotifySubscriber:
    def __init__(self, notifiers: Sequence[Notifier], clock: Clock, redact_patterns: Sequence[str], max_chars: int) -> None:
        self._n, self._clock, self._pat, self._max = tuple(notifiers), clock, tuple(redact_patterns), max_chars
        self._last_denied = -1e18

    async def _send(self, n: Notification) -> None:
        for x in self._n:
            try:
                await x.notify(n)
            except Exception:
                log.exception("notifier %s failed", x.name)

    def _cmd(self, argv: Sequence[str]) -> str:
        c = redact(" ".join(argv), self._pat, self._max)
        return c if len(c) <= PREVIEW_CHARS else c[:PREVIEW_CHARS] + "…"

    async def on_approval_requested(self, ev: ApprovalRequested) -> None:
        short = ev.approval_id[:8]
        await self._send(Notification(
            f"csb approval: {ev.alias}",
            f"request {ev.request_id}\nalias: {ev.alias}\ncmd: {self._cmd(ev.argv)}\nexpires: {ev.expires_at.isoformat()}\n"
            f"approve: csb approve {short}\ndeny: csb deny {short}", ev.approval_id, "high"))

    async def on_approval_decided(self, ev: ApprovalGranted | ApprovalDenied | ApprovalExpired) -> None:
        word = type(ev).__name__.removeprefix("Approval").lower()
        await self._send(Notification(f"csb approval {word}", f"approval {ev.approval_id[:8]} {word}", ev.approval_id, "default"))

    async def on_bridge(self, ev: BridgeEnabled | BridgeDisabled) -> None:
        word = "enabled" if isinstance(ev, BridgeEnabled) else "disabled"
        await self._send(Notification(f"csb bridge {word}", f"bridge {word} by {ev.actor}", None, "default"))

    async def on_panic(self, ev: PanicTriggered) -> None:
        await self._send(Notification("csb PANIC", f"panic triggered by {ev.actor}: bridge off, key revoked", None, "high"))

    async def on_access_denied(self, ev: AccessDenied) -> None:
        now = self._clock.monotonic()
        if now - self._last_denied < ACCESS_DENIED_NOTIFY_MIN_INTERVAL_S:
            return
        self._last_denied = now
        await self._send(Notification("csb access denied", f"reason: {ev.reason_code}", None, "default"))

    async def on_rejected(self, ev: CommandRejected) -> None:
        await self._send(Notification("csb command rejected", f"{ev.alias}: {ev.reason_code}", None, "low"))

    # ---- builtin OAuth (client names are attacker-controlled: single line, truncated, no secrets in events) ----
    @staticmethod
    def _name(n: str) -> str:
        n = "".join(ch for ch in n if ch.isprintable())
        return n if len(n) <= PREVIEW_CHARS else n[:PREVIEW_CHARS] + "…"

    async def on_oauth_client(self, ev: OAuthClientRegistered) -> None:
        await self._send(Notification("csb new OAuth client", f"{ev.kind} client registered: {self._name(ev.client_name)}", None, "default"))

    async def on_authorization_granted(self, ev: AuthorizationGranted) -> None:
        await self._send(Notification("csb session authorized", f"client {ev.client_id[:8]} authorized (consent: {ev.consent}); list: csb sessions",
                                      ev.grant_id, "default"))

    async def on_login_lockout(self, ev: LoginLockedOut) -> None:
        await self._send(Notification("csb login LOCKED OUT", f"{ev.scope} lockout level {ev.level} until {ev.locked_until.isoformat()}; unlock: csb auth unlock",
                                      None, "high"))

    async def on_token_reuse(self, ev: TokenReuseDetected) -> None:
        await self._send(Notification("csb token reuse detected", f"{ev.token_kind} replayed; session {ev.grant_id[:8]} revoked", ev.grant_id, "high"))

    async def on_session_revoked(self, ev: SessionRevoked) -> None:
        if ev.reason in ("panic", "reuse"):
            await self._send(Notification("csb sessions revoked", f"{ev.count} session(s) revoked ({ev.reason})", ev.grant_id, "high"))

    async def on_consent_requested(self, ev: ConsentRequested) -> None:
        await self._send(Notification("csb consent requested", f"client: {self._name(ev.client_name)}\nexpires: {ev.expires_at.isoformat()}\n"
                                      "approve on the host: csb consent <code shown on the login page>", ev.consent_request_id, "high"))


def wire(bus: AuditedBus, *, notify: NotifySubscriber, metrics: Metrics, cache: StatusCache, idle: IdleMonitor) -> None:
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
    bus.subscribe(ApprovalRequested, notify.on_approval_requested)  # type: ignore[arg-type]
    bus.subscribe(ApprovalGranted, notify.on_approval_decided)  # type: ignore[arg-type]
    bus.subscribe(ApprovalDenied, notify.on_approval_decided)  # type: ignore[arg-type]
    bus.subscribe(ApprovalExpired, notify.on_approval_decided)  # type: ignore[arg-type]
    bus.subscribe(BridgeEnabled, notify.on_bridge)  # type: ignore[arg-type]
    bus.subscribe(BridgeDisabled, notify.on_bridge)  # type: ignore[arg-type]
    bus.subscribe(PanicTriggered, notify.on_panic)  # type: ignore[arg-type]
    bus.subscribe(AccessDenied, notify.on_access_denied)  # type: ignore[arg-type]
    bus.subscribe(CommandRejected, notify.on_rejected)  # type: ignore[arg-type]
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
    bus.subscribe(ConsentRequested, bus.on_audit)
    bus.subscribe(ConsentDenied, bus.on_audit)
    bus.subscribe(TicketIssued, bus.on_audit)
    bus.subscribe(TicketKeyRotated, bus.on_audit)
    bus.subscribe(InlineApprovalIgnored, bus.on_audit)
    bus.subscribe(BridgeUnlocked, bus.on_audit)
    bus.subscribe(BridgeLocked, bus.on_audit)
    bus.subscribe(UnlockFailed, bus.on_audit)
    bus.subscribe(SetupStepCompleted, bus.on_audit)
    bus.subscribe(SetupStepFailed, bus.on_audit)
    bus.subscribe(OAuthClientRegistered, notify.on_oauth_client)  # type: ignore[arg-type]
    bus.subscribe(AuthorizationGranted, notify.on_authorization_granted)  # type: ignore[arg-type]
    bus.subscribe(LoginLockedOut, notify.on_login_lockout)  # type: ignore[arg-type]
    bus.subscribe(TokenReuseDetected, notify.on_token_reuse)  # type: ignore[arg-type]
    bus.subscribe(SessionRevoked, notify.on_session_revoked)  # type: ignore[arg-type]
    bus.subscribe(ConsentRequested, notify.on_consent_requested)  # type: ignore[arg-type]
