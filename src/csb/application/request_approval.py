"""RequestApproval: create a hash-bound approval, publish it, resolve it through the configured channels."""
from __future__ import annotations

import asyncio
import logging
import secrets
from collections.abc import Sequence
from typing import Literal

from csb.domain.approval import new_approval
from csb.errors import CsbError, RateLimitedError
from csb.events import ApprovalRequested, RateLimitHit
from csb.ports import ApprovalChannel, ApprovalDecision, ApprovalRequest, Clock, EventBus

from .decide_approval import ApprovalBook, DecideApproval, Entry

log = logging.getLogger("csb.approval")
MAX_PENDING_APPROVALS = 5  # S13
GRACE_S = 1.0  # channel contract says it resolves at expires_at; this guards a misbehaving channel


class RequestApproval:
    def __init__(self, *, ttl_s: int, channels: Sequence[ApprovalChannel], clock: Clock, bus: EventBus,
                 book: ApprovalBook, decide: DecideApproval) -> None:
        self._ttl, self._channels, self._clock, self._bus = ttl_s, tuple(channels), clock, bus
        self._book, self._decide = book, decide

    async def open(self, *, request_id: str, alias: str, argv: tuple[str, ...],
                   tool: Literal["ssh_read", "ssh_exec"], caller_email: str, reason: str | None) -> Entry:
        """MUST be awaited inside the tool-call task: the resolver task is a child of it, so the elicitation
        channel finds the MCP session via its ContextVar. Channels are tried in config order; `unavailable` falls through."""
        if self._book.pending_count() >= MAX_PENDING_APPROVALS:
            await self._bus.publish(RateLimitHit(at=self._clock.now(), request_id=request_id, caller_email=caller_email))
            raise RateLimitedError("too many pending approvals")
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
        except Exception:  # noqa: BLE001 - a broken channel is "unavailable"
            log.exception("approval channel %s failed", ch.name)
            return None
        return None if d.verdict == "unavailable" else d

    async def _resolve(self, e: Entry) -> None:
        a = e.approval
        req = ApprovalRequest(a.approval_id, a.request_hash, a.request_id, a.alias, a.argv, a.expires_at)
        decision: ApprovalDecision | None = None
        used: ApprovalChannel | None = None
        try:
            for ch in self._channels:
                decision = await self._ask(ch, req)
                if decision is not None:
                    used = ch
                    break
            for ch in self._channels:
                if ch is not used:
                    try:
                        await ch.cancel(a.approval_id)
                    except Exception:  # noqa: BLE001
                        log.exception("cancel failed on %s", ch.name)
            await self._decide.apply(a.approval_id, decision)
        except asyncio.CancelledError:
            raise
        except CsbError:
            log.exception("approval %s resolution failed (fail closed)", a.approval_id)
        except Exception:  # noqa: BLE001
            log.exception("approval %s resolution crashed (fail closed)", a.approval_id)
        finally:
            e.done.set()
