"""RequestApproval: create a hash-bound approval, publish it, resolve it through the configured channels."""
from __future__ import annotations

import asyncio
import logging
import secrets
from collections.abc import Sequence
from typing import Literal

from csb.domain.approval import BUDGET_LOCKOUT_S, BUDGET_MAX, ApprovalBudget, new_approval
from csb.errors import CsbError, RateLimitedError
from csb.events import ApprovalRequested, RateLimitHit
from csb.ports import ApprovalChannel, ApprovalDecision, ApprovalRequest, Clock, EventBus

from .decide_approval import ApprovalBook, DecideApproval, Entry

log = logging.getLogger("csb.approval")
MAX_PENDING_APPROVALS = 5  # S13
GRACE_S = 1.0  # channel contract says it resolves at expires_at; this guards a misbehaving channel


class RequestApproval:
    def __init__(self, *, ttl_s: int, channels: Sequence[ApprovalChannel], clock: Clock, bus: EventBus,
                 book: ApprovalBook, decide: DecideApproval,
                 max_failures: int = BUDGET_MAX, failure_lockout_s: int = BUDGET_LOCKOUT_S) -> None:
        """Amendment 13: `channels` = the CLI channel only (out-of-band `csb approve|deny`); only built when approval.mode != "none"."""
        self._ttl, self._channels, self._clock, self._bus = ttl_s, tuple(channels), clock, bus
        self._book, self._decide = book, decide
        self._budget = ApprovalBudget(max_failures, failure_lockout_s)

    async def open(self, *, request_id: str, alias: str, argv: tuple[str, ...],
                   tool: Literal["ssh_read", "ssh_exec"], caller_email: str, reason: str | None) -> Entry:
        """MUST be awaited inside the tool-call task. `unavailable` channels fall through (=> nobody can grant => fail closed)."""
        if self._book.pending_count() >= MAX_PENDING_APPROVALS:
            await self._bus.publish(RateLimitHit(at=self._clock.now(), request_id=request_id, caller_email=caller_email))
            raise RateLimitedError("too many pending approvals")
        wait = self._budget.retry_after_s(caller_email, self._clock.now())
        if wait:
            await self._bus.publish(RateLimitHit(at=self._clock.now(), request_id=request_id, caller_email=caller_email))
            raise RateLimitedError("too many denied/expired approvals; try later", retry_after_s=wait)
        a = new_approval(secrets.token_hex(16), request_id, alias, argv, self._clock.now(), self._ttl)
        e = Entry(a, tool, caller_email, reason)
        self._book.add(e)
        await self._bus.publish(ApprovalRequested(
            at=self._clock.now(), request_id=request_id, approval_id=a.approval_id, alias=alias, argv=argv,
            request_hash=a.request_hash, expires_at=a.expires_at, channels=tuple(c.name for c in self._channels)))
        e.task = asyncio.create_task(self._resolve(e))
        return e

    async def _ask(self, ch: ApprovalChannel, req: ApprovalRequest) -> ApprovalDecision | None:
        left = (req.expires_at - self._clock.now()).total_seconds()
        try:
            d = await asyncio.wait_for(ch.request(req), timeout=max(0.0, left) + GRACE_S)
        except TimeoutError:
            return ApprovalDecision(req.approval_id, req.request_hash, "expired", ch.name, "")
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("approval channel %s failed", ch.name)
            return None
        return None if d.verdict == "unavailable" else d

    async def _resolve(self, e: Entry) -> None:
        a = e.approval
        req = ApprovalRequest(a.approval_id, a.request_hash, a.request_id, a.alias, a.argv, a.expires_at, reason=e.reason)
        decision: ApprovalDecision | None = None
        used: ApprovalChannel | None = None
        tasks: dict[asyncio.Task[ApprovalDecision | None], ApprovalChannel] = {}
        try:
            tasks = {asyncio.create_task(self._ask(ch, req)): ch for ch in self._channels}
            waiting = set(tasks)
            while waiting and decision is None:
                done, waiting = await asyncio.wait(waiting, return_when=asyncio.FIRST_COMPLETED)
                for t in done:
                    d = None if t.cancelled() else t.result()
                    if d is not None and d.verdict != "unavailable" and decision is None:
                        decision, used = d, tasks[t]
            for t in tasks:
                t.cancel()
            for ch in self._channels:
                if ch is not used:
                    try:
                        await ch.cancel(a.approval_id)
                    except Exception:
                        log.exception("cancel failed on %s", ch.name)
            new = await self._decide.apply(a.approval_id, decision)
            if new.state in ("DENIED", "EXPIRED"):
                self._budget.record_failure(e.caller_email, self._clock.now())
        except asyncio.CancelledError:
            raise
        except CsbError:
            log.exception("approval %s resolution failed (fail closed)", a.approval_id)
        except Exception:
            log.exception("approval %s resolution crashed (fail closed)", a.approval_id)
        finally:
            for t in tasks:
                t.cancel()
            e.done.set()
