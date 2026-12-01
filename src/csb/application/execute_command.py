"""ExecuteCommand: the ssh_read / ssh_exec / ssh_poll flow. Amendment 13: rate limit -> (approval.mode != "none": classify + approval) -> SshExecutor.
Default mode "none": no classification, no approval code path; the executor (peer-cred, allowlist, ON/OFF) is the enforcement point."""
from __future__ import annotations

import asyncio
from collections.abc import Mapping
from typing import Any, Literal

from csb.config.schema import Config
from csb.domain.approval import consume
from csb.domain.classification import classify, redact
from csb.domain.hashing import request_hash
from csb.domain.ratelimit import TokenBucket
from csb.errors import (
    AliasNotAllowedError,
    ApprovalDeniedError,
    ApprovalExpiredError,
    ApprovalNotFoundError,
    ApprovalReplayError,
    CsbError,
    PolicyDeniedError,
    RateLimitedError,
)
from csb.events import (
    CommandClassified,
    CommandCompleted,
    CommandFailed,
    CommandRejected,
    CommandRequested,
    CommandStarted,
    RateLimitHit,
)
from csb.ports import AccessClaims, Clock, EventBus, SshExecutor, SshRequest

from .bridge_state import BridgeStateService
from .common import new_request_id
from .decide_approval import ApprovalBook, DecideApproval, Entry
from .idle import IdleMonitor
from .request_approval import RequestApproval

MCP_WAIT_S = 45.0  # how long a tool call waits for an approval before returning {"status": "pending"} (cloud sessions expire, F6)


class ExecuteCommand:
    def __init__(self, *, cfg: Config, clock: Clock, bus: EventBus, ssh: SshExecutor, state: BridgeStateService,
                 idle: IdleMonitor, book: ApprovalBook | None = None, approvals: RequestApproval | None = None,
                 decide: DecideApproval | None = None, wait_s: float = MCP_WAIT_S) -> None:
        """`book/approvals/decide` are wired only when approval.mode != "none" (without them the mode is forced to none)."""
        self._cfg, self._clock, self._bus, self._ssh, self._state = cfg, clock, bus, ssh, state
        self._book, self._approvals, self._decide, self._idle = book, approvals, decide, idle
        self._mode = cfg.approval.mode if (book and approvals and decide) else "none"
        self._wait_s = wait_s
        self._buckets: dict[str, TokenBucket] = {}
        self._sem = asyncio.Semaphore(cfg.server.max_concurrent)

    # ---- entry points ----
    async def execute(self, *, tool: Literal["ssh_read", "ssh_exec"], alias: str, argv: tuple[str, ...],
                      reason: str | None, caller: AccessClaims) -> Mapping[str, Any]:
        rid = new_request_id()
        self._idle.touch()
        try:
            return await self._execute(rid, tool, alias, argv, reason, caller)
        except CsbError as e:
            await self._reject(rid, alias, e)
            raise

    async def poll(self, *, approval_id: str, caller: AccessClaims) -> Mapping[str, Any]:
        self._idle.touch()
        e = self._book.get(approval_id) if self._book else None
        if e is None or e.caller_email != caller.email:
            raise ApprovalNotFoundError("unknown approval", approval_id=approval_id)
        try:
            return await self._await_and_run(e)
        except CsbError as err:
            await self._reject(e.approval.request_id, e.approval.alias, err)
            raise

    # ---- internals ----
    async def _reject(self, rid: str, alias: str, e: CsbError) -> None:
        if not e.details.get("reported"):
            await self._bus.publish(CommandRejected(at=self._clock.now(), request_id=rid, alias=alias, reason_code=e.code))

    def _rate_limit(self, email: str, rid: str) -> TokenBucket:
        return self._buckets.setdefault(email, TokenBucket(self._cfg.server.rate_limit_per_min, self._clock.monotonic()))

    async def _hit(self, rid: str, email: str, msg: str) -> RateLimitedError:
        await self._bus.publish(RateLimitHit(at=self._clock.now(), request_id=rid, caller_email=email))
        return RateLimitedError(msg)

    async def _execute(self, rid: str, tool: Literal["ssh_read", "ssh_exec"], alias: str, argv: tuple[str, ...],
                       reason: str | None, caller: AccessClaims) -> Mapping[str, Any]:
        self._state.ensure_serving()
        acfg = self._cfg.aliases.get(alias)
        if acfg is None:
            raise AliasNotAllowedError(f"alias {alias!r} is not configured", alias=alias)
        if not self._rate_limit(caller.email, rid).allow(self._clock.monotonic()):
            raise await self._hit(rid, caller.email, "rate limit exceeded")
        await self._bus.publish(CommandRequested(  # write-ahead audit (AuditedBus), fail closed
            at=self._clock.now(), request_id=rid, alias=alias, argv=argv, caller_email=caller.email, tool=tool))
        if self._mode == "none":
            return await self._run(rid, alias, argv, None)
        c = classify(alias, argv, self._cfg.policy, acfg)
        h = request_hash(alias, argv, rid)
        await self._bus.publish(CommandClassified(
            at=self._clock.now(), request_id=rid, alias=alias, argv=argv, command_class=c.command_class,
            matched_rule=c.matched_rule or c.deny_rule, request_hash=h))
        if c.denied:
            raise PolicyDeniedError(f"command matches deny rule {c.deny_rule!r}", rule=c.deny_rule)
        if tool == "ssh_read" and c.command_class != "read":
            raise PolicyDeniedError("ssh_read only accepts read-class commands; use ssh_exec", alias=alias)
        if self._mode == "writes" and c.command_class == "read":
            return await self._run(rid, alias, argv, None)
        assert self._approvals is not None
        e = await self._approvals.open(request_id=rid, alias=alias, argv=argv, tool=tool, caller_email=caller.email, reason=reason)
        return await self._await_and_run(e)

    async def _await_and_run(self, e: Entry) -> Mapping[str, Any]:
        a = e.approval
        if a.state == "PENDING":
            try:
                await asyncio.wait_for(e.done.wait(), timeout=self._wait_s)
            except TimeoutError:
                if self._decide is not None:
                    await self._decide.expire_if_due(a.approval_id)
                if e.approval.state == "PENDING":
                    return {"status": "pending", "approval_id": a.approval_id, "expires_at": a.expires_at.isoformat()}
            a = e.approval
        if a.state == "CONSUMED":
            raise ApprovalReplayError("approval already consumed", approval_id=a.approval_id)
        if a.state == "EXPIRED":
            raise ApprovalExpiredError("approval expired", approval_id=a.approval_id)
        if a.state != "GRANTED":  # DENIED, or still PENDING after a failed resolution (fail closed)
            raise ApprovalDeniedError("approval denied", approval_id=a.approval_id)
        return await self._run(a.request_id, a.alias, a.argv, e)

    async def _run(self, rid: str, alias: str, argv: tuple[str, ...], e: Entry | None) -> Mapping[str, Any]:
        self._state.ensure_serving()  # off/panic may have happened while waiting for approval
        if self._sem.locked():  # before consuming: a refused call must not burn the approval
            raise await self._hit(rid, e.caller_email if e else "", "too many concurrent commands")
        if e is not None:
            assert self._book is not None and self._decide is not None
            try:  # re-hash the REAL argv right before spawn; one-time; sync between check and store
                self._book.set(consume(e.approval, request_hash(alias, argv, e.approval.request_id), self._clock.now()))
            except ApprovalExpiredError:
                await self._decide.expire_if_due(e.approval.approval_id)
                raise
        t0 = self._clock.monotonic()
        async with self._sem:
            await self._bus.publish(CommandStarted(at=self._clock.now(), request_id=rid, alias=alias, argv=argv))
            try:
                res = await self._ssh.run(SshRequest(alias, argv, self._cfg.ssh.exec_timeout_s, self._cfg.ssh.max_output_bytes))
            except Exception as err:
                ce = err if isinstance(err, CsbError) else CsbError("ssh execution failed")
                ce.details["reported"] = True
                await self._bus.publish(CommandFailed(
                    at=self._clock.now(), request_id=rid, alias=alias, error_code=ce.code,
                    duration_ms=int((self._clock.monotonic() - t0) * 1000)))
                if ce is err:
                    raise
                raise ce from err
        await self._bus.publish(CommandCompleted(
            at=self._clock.now(), request_id=rid, alias=alias, exit_status=res.exit_status, duration_ms=res.duration_ms,
            stdout_bytes=len(res.stdout.encode()), stderr_bytes=len(res.stderr.encode()), truncated=res.truncated))
        pats, cap = self._cfg.policy.redact_patterns, self._cfg.ssh.max_output_bytes + 1  # no truncation here, only redaction
        so, se = redact(res.stdout, pats, cap), redact(res.stderr, pats, cap)
        out: dict[str, Any] = {"stdout": so, "stderr": se, "exit_status": res.exit_status,
                               "truncated": res.truncated, "duration_ms": res.duration_ms,
                               "redacted": so != res.stdout or se != res.stderr}
        if e is not None:
            out["approval_id"] = e.approval.approval_id
        return out
