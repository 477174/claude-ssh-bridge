"""Frozen event contract. Events are immutable facts emitted AFTER state is persisted.
Each event: producer(s) and consumer(s) documented in docs/STUDY.md §6 (guard test enforces)."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Literal

CommandClass = Literal["read", "exec"]


@dataclass(frozen=True, slots=True, kw_only=True)
class Event:
    at: datetime
    request_id: str | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class CommandRequested(Event):
    alias: str
    argv: tuple[str, ...]
    caller_email: str
    tool: str  # "ssh_read" | "ssh_exec"


@dataclass(frozen=True, slots=True, kw_only=True)
class CommandClassified(Event):
    alias: str
    argv: tuple[str, ...]
    command_class: CommandClass
    matched_rule: str | None
    request_hash: str


@dataclass(frozen=True, slots=True, kw_only=True)
class CommandRejected(Event):
    alias: str
    reason_code: str  # error code from errors.py


@dataclass(frozen=True, slots=True, kw_only=True)
class ApprovalRequested(Event):
    approval_id: str
    alias: str
    argv: tuple[str, ...]
    request_hash: str
    expires_at: datetime
    channels: tuple[str, ...]


@dataclass(frozen=True, slots=True, kw_only=True)
class ApprovalGranted(Event):
    approval_id: str
    request_hash: str
    channel: str
    approver: str


@dataclass(frozen=True, slots=True, kw_only=True)
class ApprovalDenied(Event):
    approval_id: str
    request_hash: str
    channel: str
    approver: str


@dataclass(frozen=True, slots=True, kw_only=True)
class ApprovalExpired(Event):
    approval_id: str
    request_hash: str


@dataclass(frozen=True, slots=True, kw_only=True)
class CommandStarted(Event):
    alias: str
    argv: tuple[str, ...]


@dataclass(frozen=True, slots=True, kw_only=True)
class CommandCompleted(Event):
    alias: str
    exit_status: int
    duration_ms: int
    stdout_bytes: int
    stderr_bytes: int
    truncated: bool


@dataclass(frozen=True, slots=True, kw_only=True)
class CommandFailed(Event):
    alias: str
    error_code: str
    duration_ms: int


@dataclass(frozen=True, slots=True, kw_only=True)
class BridgeEnabled(Event):
    actor: str = "cli"


@dataclass(frozen=True, slots=True, kw_only=True)
class BridgeDisabled(Event):
    actor: str = "cli"


@dataclass(frozen=True, slots=True, kw_only=True)
class PanicTriggered(Event):
    actor: str = "cli"


@dataclass(frozen=True, slots=True, kw_only=True)
class AccessDenied(Event):
    reason_code: str  # invalid_token | access_denied
    remote_addr: str | None = None
    email: str | None = None
    suppressed: int = 0  # A9: rate-suppressed lines aggregated into this one


@dataclass(frozen=True, slots=True, kw_only=True)
class ConfigDriftDetected(Event):
    artefact: str


@dataclass(frozen=True, slots=True, kw_only=True)
class RateLimitHit(Event):
    caller_email: str


@dataclass(frozen=True, slots=True, kw_only=True)
class OAuthClientRegistered(Event):
    client_id: str
    client_name: str
    kind: Literal["dcr", "cimd"]
    redirect_uris: tuple[str, ...]


@dataclass(frozen=True, slots=True, kw_only=True)
class AuthorizationGranted(Event):
    grant_id: str
    client_id: str
    scopes: tuple[str, ...]
    resource: str
    consent: Literal["cli", "not_required"]


@dataclass(frozen=True, slots=True, kw_only=True)
class TokenIssued(Event):  # authorization_code exchange; NEVER carries token values
    grant_id: str
    client_id: str
    access_expires_at: datetime


@dataclass(frozen=True, slots=True, kw_only=True)
class TokenRefreshed(Event):
    grant_id: str
    client_id: str
    access_expires_at: datetime


@dataclass(frozen=True, slots=True, kw_only=True)
class TokenReuseDetected(Event):  # presented a used code or already-rotated refresh token => whole grant revoked
    grant_id: str
    client_id: str
    token_kind: Literal["authorization_code", "refresh_token"]
    remote_addr: str | None = None  # H7


@dataclass(frozen=True, slots=True, kw_only=True)
class LoginFailed(Event):
    client_id: str | None
    reason: Literal["invalid_code", "replayed_code", "bad_csrf", "expired", "locked"]
    remote_addr: str | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class TicketIssued(Event):  # H1: one-time gate ticket minted; NEVER carries mac/key. producer=ExecuteCommand, consumer=audit
    alias: str
    nonce: str
    expires_at: datetime
    approval_id: str | None  # None => ssh_read on an alias with read_without_approval


@dataclass(frozen=True, slots=True, kw_only=True)
class TicketKeyRotated(Event):  # H1/H4: key rotated or destroyed (panic). producer=TargetAdmin/Panic, consumer=audit
    alias: str | None  # None = all
    action: Literal["rotated", "destroyed"]
    actor: str = "cli"


@dataclass(frozen=True, slots=True, kw_only=True)
class InlineApprovalIgnored(Event):  # H2: a non-grant channel (elicitation) answered "approve" and was ignored. producer=RequestApproval, consumer=audit
    approval_id: str
    alias: str
    channel: str


@dataclass(frozen=True, slots=True, kw_only=True)
class BridgeUnlocked(Event):  # H14: vault decrypted into memory, agent started. NEVER carries passphrase/key material. producer=Vault/Facade.on, consumer=audit
    actor: str = "cli"


@dataclass(frozen=True, slots=True, kw_only=True)
class BridgeLocked(Event):  # H14: in-memory secrets wiped, agent killed, tmpfs credential deleted. producer=Vault/Facade/Panic/Idle, consumer=audit
    reason: Literal["off", "idle", "panic", "stop", "cli"]


@dataclass(frozen=True, slots=True, kw_only=True)
class UnlockFailed(Event):  # H14: wrong passphrase / refused while rate-limited. NEVER carries the attempt. producer=Vault, consumer=audit
    attempt: int  # consecutive failures
    locked_until: datetime | None = None
    peer_uid: int | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class LoginLockedOut(Event):
    scope: Literal["client", "global"]
    client_id: str | None
    locked_until: datetime
    level: int  # consecutive lockouts (duration = base_s * 2**(level-1), capped)
    remote_addr: str | None = None  # H7


@dataclass(frozen=True, slots=True, kw_only=True)
class SessionRevoked(Event):
    grant_id: str | None  # None = bulk
    client_id: str | None
    count: int
    reason: Literal["cli", "reuse", "panic", "off", "totp_reset", "expired", "client_deleted"]
    actor: str = "cli"


@dataclass(frozen=True, slots=True, kw_only=True)
class ConsentRequested(Event):  # a login awaits CLI consent; NEVER carries the consent code (owner reads it on the login page)
    consent_request_id: str  # opaque public id; NOT the code and not derivable from it
    client_name: str
    created_at: datetime
    expires_at: datetime
    remote_addr: str | None = None  # H7 (requester IP, shown by `csb consent`)


@dataclass(frozen=True, slots=True, kw_only=True)
class ConsentDenied(Event):  # owner denied a pending consent on the host; NEVER carries the consent code
    client_id: str
    actor: str


@dataclass(frozen=True, slots=True, kw_only=True)
class SetupStepCompleted(Event):  # Amendment 10; never carries secrets/passphrase/codes
    step: str
    changed: bool  # False = already done (idempotent no-op)
    duration_ms: int


@dataclass(frozen=True, slots=True, kw_only=True)
class SetupStepFailed(Event):  # Amendment 10
    step: str
    code: str  # errors.py code
    message: str


ALL_EVENTS: tuple[type[Event], ...] = (
    CommandRequested, CommandClassified, CommandRejected, ApprovalRequested, ApprovalGranted,
    ApprovalDenied, ApprovalExpired, CommandStarted, CommandCompleted, CommandFailed,
    BridgeEnabled, BridgeDisabled, PanicTriggered, AccessDenied, ConfigDriftDetected, RateLimitHit,
    OAuthClientRegistered, AuthorizationGranted, TokenIssued, TokenRefreshed, TokenReuseDetected,
    LoginFailed, LoginLockedOut, SessionRevoked, ConsentRequested, ConsentDenied, TicketIssued, TicketKeyRotated,
    InlineApprovalIgnored, BridgeUnlocked, BridgeLocked, UnlockFailed,
    SetupStepCompleted, SetupStepFailed,
)
