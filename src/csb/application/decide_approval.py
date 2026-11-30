"""Approval book (in-memory, authoritative state of every approval) and the DecideApproval use case."""
from __future__ import annotations

import asyncio
from dataclasses import dataclass, field, replace
from typing import Literal

from csb.domain.approval import Approval, deny, expire, grant
from csb.domain.hashing import hashes_equal
from csb.errors import ApprovalExpiredError, CsbError
from csb.events import ApprovalDenied, ApprovalExpired, ApprovalGranted
from csb.ports import ApprovalDecision, Clock, EventBus

RETAIN_S = 3600  # terminal approvals stay queryable (replay detection) this long after expiry
SYSTEM = "system"


@dataclass(slots=True)
class Entry:
    approval: Approval
    tool: Literal["ssh_read", "ssh_exec"]
    caller_email: str
    reason: str | None
    done: asyncio.Event = field(default_factory=asyncio.Event)
    task: asyncio.Task[None] | None = None


class ApprovalBook:
    def __init__(self, clock: Clock) -> None:
        self._clock = clock
        self._items: dict[str, Entry] = {}

    def add(self, e: Entry) -> None:
        now = self._clock.now()
        for k in [k for k, v in self._items.items()
                  if v.approval.state not in ("PENDING", "GRANTED") and (now - v.approval.expires_at).total_seconds() > RETAIN_S]:
            del self._items[k]
        self._items[e.approval.approval_id] = e

    def get(self, approval_id: str) -> Entry | None:
        return self._items.get(approval_id)

    def set(self, approval: Approval) -> None:
        self._items[approval.approval_id].approval = approval

    def pending(self) -> list[Entry]:
        return [e for e in self._items.values() if e.approval.state == "PENDING"]

    def pending_count(self) -> int:
        return len(self.pending())


class DecideApproval:
    def __init__(self, *, book: ApprovalBook, clock: Clock, bus: EventBus) -> None:
        self._book, self._clock, self._bus = book, clock, bus

    async def apply(self, approval_id: str, d: ApprovalDecision | None) -> Approval:
        """Apply a channel decision (None = no channel could ask => deny). First decision wins; state is stored
        before the event is published. A failing audit write on ApprovalGranted fails closed (approval is denied)."""
        e = self._book.get(approval_id)
        if e is None:
            raise CsbError("unknown approval", approval_id=approval_id)
        a, now = e.approval, self._clock.now()
        try:
            if a.state != "PENDING":
                return a
            if d is not None and (d.approval_id != a.approval_id or not hashes_equal(d.request_hash, a.request_hash)):
                d = ApprovalDecision(a.approval_id, a.request_hash, "denied", d.channel, d.approver)
            if d is not None and d.verdict == "granted":
                try:
                    new = grant(a, d.approver, d.channel, now)
                except ApprovalExpiredError:
                    return await self._expired(a)
                self._book.set(new)
                try:
                    await self._bus.publish(ApprovalGranted(
                        at=now, request_id=a.request_id, approval_id=a.approval_id,
                        request_hash=a.request_hash, channel=d.channel, approver=d.approver))
                except CsbError:
                    self._book.set(replace(new, state="DENIED"))  # fail closed
                    raise
                return new
            if d is not None and d.verdict == "expired":
                return await self._expired(a)
            who, ch = (d.approver, d.channel) if d is not None and d.verdict == "denied" else (SYSTEM, SYSTEM)
            return await self._denied(a, who, ch)
        finally:
            e.done.set()

    async def _denied(self, a: Approval, approver: str, channel: str) -> Approval:
        try:
            new = deny(a, approver, channel, self._clock.now())
        except ApprovalExpiredError:
            return await self._expired(a)
        self._book.set(new)
        await self._bus.publish(ApprovalDenied(
            at=self._clock.now(), request_id=a.request_id, approval_id=a.approval_id,
            request_hash=a.request_hash, channel=channel, approver=approver))
        return new

    async def _expired(self, a: Approval) -> Approval:
        new = replace(expire(a, self._clock.now()), state="EXPIRED")
        self._book.set(new)
        await self._bus.publish(ApprovalExpired(
            at=self._clock.now(), request_id=a.request_id, approval_id=a.approval_id, request_hash=a.request_hash))
        return new

    async def expire_if_due(self, approval_id: str) -> Approval | None:
        """Expiry timer hook (PENDING/GRANTED past expires_at => EXPIRED + event)."""
        e = self._book.get(approval_id)
        if e is None:
            return None
        a = e.approval
        if a.state in ("PENDING", "GRANTED") and self._clock.now() >= a.expires_at:
            try:
                return await self._expired(a)
            finally:
                e.done.set()
        return a

    async def cancel_all(self, reason: str) -> None:
        """Deny every pending approval (bridge off / panic) and stop their waiters."""
        for e in self._book.pending():
            if e.task is not None:
                e.task.cancel()
            try:
                await self._denied(e.approval, SYSTEM, reason)
            finally:
                e.done.set()
