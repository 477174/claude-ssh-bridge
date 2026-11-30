"""Frozen event contract. Events are immutable facts emitted AFTER state is persisted.
Each event: producer(s) and consumer(s) documented in docs/STUDY.md §6 (guard test enforces)."""
from __future__ import annotations

from dataclasses import dataclass, field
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


@dataclass(frozen=True, slots=True, kw_only=True)
class ConfigDriftDetected(Event):
    artefact: str


@dataclass(frozen=True, slots=True, kw_only=True)
class RateLimitHit(Event):
    caller_email: str


ALL_EVENTS: tuple[type[Event], ...] = (
    CommandRequested, CommandClassified, CommandRejected, ApprovalRequested, ApprovalGranted,
    ApprovalDenied, ApprovalExpired, CommandStarted, CommandCompleted, CommandFailed,
    BridgeEnabled, BridgeDisabled, PanicTriggered, AccessDenied, ConfigDriftDetected, RateLimitHit,
)
