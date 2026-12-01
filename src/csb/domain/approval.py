"""Approval FSM. PENDING->GRANTED->CONSUMED; PENDING->DENIED|EXPIRED; GRANTED->EXPIRED. First decision wins."""
from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from typing import Literal

from csb.domain.hashing import hashes_equal, request_hash
from csb.errors import ApprovalDeniedError, ApprovalExpiredError, ApprovalReplayError

State = Literal["PENDING", "GRANTED", "DENIED", "EXPIRED", "CONSUMED"]


@dataclass(frozen=True, slots=True)
class Approval:
    approval_id: str
    request_hash: str
    request_id: str
    alias: str
    argv: tuple[str, ...]
    state: State
    created_at: datetime
    expires_at: datetime
    decided_by: str | None = None
    channel: str | None = None


def new_approval(approval_id: str, request_id: str, alias: str, argv: Sequence[str], now: datetime, ttl_s: int) -> Approval:
    argv_t = tuple(argv)
    return Approval(approval_id, request_hash(alias, argv_t, request_id), request_id, alias, argv_t,
                    "PENDING", now, now + timedelta(seconds=ttl_s))


def _decide(a: Approval, state: State, approver: str, channel: str, now: datetime) -> Approval:
    if a.state != "PENDING":
        if a.state == "EXPIRED":
            raise ApprovalExpiredError("approval expired", approval_id=a.approval_id)
        raise ApprovalReplayError("approval already decided", approval_id=a.approval_id, state=a.state)
    if now >= a.expires_at:
        raise ApprovalExpiredError("approval expired", approval_id=a.approval_id)
    return replace(a, state=state, decided_by=approver, channel=channel)


def grant(a: Approval, approver: str, channel: str, now: datetime) -> Approval:
    return _decide(a, "GRANTED", approver, channel, now)


def deny(a: Approval, approver: str, channel: str, now: datetime) -> Approval:
    return _decide(a, "DENIED", approver, channel, now)


def expire(a: Approval, now: datetime) -> Approval:
    """PENDING/GRANTED past expires_at => EXPIRED. Otherwise unchanged (terminal states stay)."""
    if a.state in ("PENDING", "GRANTED") and now >= a.expires_at:
        return replace(a, state="EXPIRED")
    return a


def consume(a: Approval, actual_request_hash: str, now: datetime) -> Approval:
    """One-time use right before spawn: needs GRANTED, unexpired, constant-time hash match."""
    if a.state == "CONSUMED":
        raise ApprovalReplayError("approval already consumed", approval_id=a.approval_id)
    if a.state == "EXPIRED":
        raise ApprovalExpiredError("approval expired", approval_id=a.approval_id)
    if a.state != "GRANTED":
        raise ApprovalDeniedError("approval not granted", approval_id=a.approval_id, state=a.state)
    if now >= a.expires_at:
        raise ApprovalExpiredError("approval expired", approval_id=a.approval_id)
    if not hashes_equal(a.request_hash, actual_request_hash):
        raise ApprovalDeniedError("request hash mismatch", approval_id=a.approval_id)
    return replace(a, state="CONSUMED")


# H2/F6 approval budget: BUDGET_MAX denials/timeouts within BUDGET_WINDOW_S => new requests refused for BUDGET_LOCKOUT_S.
BUDGET_MAX = 3
BUDGET_WINDOW_S = 600
BUDGET_LOCKOUT_S = 300


class ApprovalBudget:
    """Per-caller failure budget (pure, in-memory)."""

    def __init__(self, max_failures: int = BUDGET_MAX, lockout_s: int = BUDGET_LOCKOUT_S) -> None:
        self._max, self._lockout = max_failures, lockout_s
        self._fails: dict[str, list[datetime]] = {}
        self._locked_until: dict[str, datetime] = {}

    def retry_after_s(self, caller: str, now: datetime) -> int:
        """0 = allowed; otherwise seconds until the lockout ends."""
        until = self._locked_until.get(caller)
        if until is None or now >= until:
            self._locked_until.pop(caller, None)
            return 0
        return max(1, int((until - now).total_seconds()))

    def record_failure(self, caller: str, now: datetime) -> None:
        cut = now - timedelta(seconds=BUDGET_WINDOW_S)
        fails = [t for t in self._fails.get(caller, []) if t > cut]
        fails.append(now)
        if len(fails) >= self._max:
            self._locked_until[caller] = now + timedelta(seconds=self._lockout)
            fails = []
        self._fails[caller] = fails
