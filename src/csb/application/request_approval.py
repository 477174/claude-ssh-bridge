"""RequestApproval: create a hash-bound approval, publish it, resolve it through the configured channels."""
from __future__ import annotations

import asyncio
import logging
import secrets
from collections.abc import Callable, Sequence
from typing import Literal

from csb.domain.approval import BUDGET_LOCKOUT_S, BUDGET_MAX, ApprovalBudget, new_approval
from csb.errors import CsbError, RateLimitedError
from csb.events import ApprovalRequested, InlineApprovalIgnored, RateLimitHit
from csb.ports import ApprovalChannel, ApprovalDecision, ApprovalRequest, Clock, EventBus

from .decide_approval import ApprovalBook, DecideApproval, Entry

log = logging.getLogger("csb.approval")
MAX_PENDING_APPROVALS = 5  # S13
GRACE_S = 1.0  # channel contract says it resolves at expires_at; this guards a misbehaving channel


class RequestApproval:
    def __init__(self, *, ttl_s: int, channels: Sequence[ApprovalChannel], clock: Clock, bus: EventBus,
                 book: ApprovalBook, decide: DecideApproval, grant_channels: Sequence[str] = ("cli",),
                 allow_inline: Callable[[str], bool] = lambda alias: False,
                 max_failures: int = BUDGET_MAX, failure_lockout_s: int = BUDGET_LOCKOUT_S) -> None:
        """H2: `channels` = where the request is shown; only `grant_channels` can resolve it, and "elicitation" only
        when `allow_inline(alias)` (AliasCfg.allow_inline_approval) is true as well. Deny is accepted from any channel."""
        self._ttl, self._channels, self._clock, self._bus = ttl_s, tuple(channels), clock, bus
        self._book, self._decide = book, decide
        self._grant, self._inline = frozenset(grant_channels), allow_inline
        self._budget = ApprovalBudget(max_failures, failure_lockout_s)

    def _may_grant(self, ch: ApprovalChannel, alias: str) -> bool:
        if ch.name not in self._grant:
            return False
        return ch.name != "elicitation" or self._inline(alias)

    async def open(self, *, request_id: str, alias: str, argv: tuple[str, ...],
                   tool: Literal["ssh_read", "ssh_exec"], caller_email: str, reason: str | None) -> Entry:
        """MUST be awaited inside the tool-call task: the resolver task is a child of it, so the elicitation
        channel finds the MCP session via its ContextVar. Channels are tried in config order; `unavailable` falls through."""
        if self._book.pending_count() >= MAX_PENDING_APPROVALS:
            await self._bus.publish(RateLimitHit(at=self._clock.now(), request_id=request_id, caller_email=caller_email))
            raise RateLimitedError("too many pending approvals")
        wait = self._budget.retry_after_s(caller_email, self._clock.now())
        if wait:
            await self._bus.publish(RateLimitHit(at=self._clock.now(), request_id=request_id, caller_email=caller_email))
            raise RateLimitedError("too many denied/expired approvals; try later", retry_after_s=wait)
        a = new_approval(secrets.token_urlsafe(16), request_id, alias, argv, self._clock.now(), self._ttl)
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
            while waiting and decision is None:  # first_wins among grant channels; informational ones can only deny
                done, waiting = await asyncio.wait(waiting, return_when=asyncio.FIRST_COMPLETED)
                for t in done:
                    ch, d = tasks[t], (None if t.cancelled() else t.result())
                    if d is None or d.verdict == "unavailable":
                        continue
                    if d.verdict == "denied" or (d.verdict in ("granted", "expired") and self._may_grant(ch, a.alias)):
                        if decision is None:
                            decision, used = d, ch
                    elif d.verdict == "granted":
                        await self._bus.publish(InlineApprovalIgnored(
                            at=self._clock.now(), request_id=a.request_id, approval_id=a.approval_id,
                            alias=a.alias, channel=ch.name))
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
