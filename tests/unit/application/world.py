"""Test harness: the application layer wired with the shared fakes (no adapters). Amendment 13: SshExecutor/ExecutorControl = FakeExecutor."""
from __future__ import annotations

import asyncio
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from csb import application as app
from csb.config.schema import ApprovalCfg, BridgeCfg, Config, ServerCfg
from csb.ports import AccessClaims, ApprovalChannel, ApprovalDecision, ApprovalRequest, SshResult
from tests.fakes.executor import FakeExecutor
from tests.fakes.ports import (
    FakeApprovalChannel,
    FakeAuditSink,
    FakeClock,
    FakeConfigStore,
    FakeEventBus,
    FakeTunnelController,
)
from tests.fakes.samples import EMAIL, ISSUER, T0, sample_config


def make_cfg(*, rate: int = 20, concurrent: int = 2, ttl: int = 10, idle_min: int = 1, mode: str = "none",
             revoke_on_off: bool = True) -> Config:
    from csb.config.schema import AliasCfg
    return sample_config(
        server=ServerCfg(rate_limit_per_min=rate, max_concurrent=concurrent),
        approval=ApprovalCfg(channels=("cli",), ttl_s=ttl, mode=mode),
        bridge=BridgeCfg(idle_auto_off_minutes=idle_min, revoke_on_off=revoke_on_off),
        aliases={"web-1": AliasCfg(), "prod-db": AliasCfg(read_patterns=("hostname",))},
    )


CALLER = AccessClaims(EMAIL, "sub", ("aud",), ISSUER, T0)
OTHER = AccessClaims("other@example.com", "sub2", ("aud",), ISSUER, T0)


class ScriptedChannel:
    """Channel answering immediately with a fixed verdict."""

    def __init__(self, name: str, verdict: str, *, hash_override: str | None = None, approver: str = "tester") -> None:
        self.name, self.verdict, self.hash_override, self.approver = name, verdict, hash_override, approver
        self.requests: list[ApprovalRequest] = []
        self.cancelled: list[str] = []

    async def request(self, req: ApprovalRequest) -> ApprovalDecision:
        self.requests.append(req)
        return ApprovalDecision(req.approval_id, self.hash_override or req.request_hash,
                                self.verdict, self.name, self.approver)  # type: ignore[arg-type]

    async def cancel(self, approval_id: str) -> None:
        self.cancelled.append(approval_id)


class GatedExecutor(FakeExecutor):
    """run() blocks until `gate` is set (concurrency tests)."""

    def __init__(self) -> None:
        super().__init__(("web-1", "prod-db"), on=True)
        self.gate = asyncio.Event()

    async def run(self, req: Any) -> SshResult:
        await self.gate.wait()
        return await super().run(req)


class FailingExecutor(FakeExecutor):
    async def run(self, req: Any) -> SshResult:
        from csb.errors import SshTimeoutError
        raise SshTimeoutError("boom")


class FakeOAuth:
    """Only the revoke surface the use cases touch (OAuthService.revoke_all)."""

    def __init__(self, count: int = 3, fail: bool = False) -> None:
        self.count, self.fail, self.calls = count, fail, []

    async def revoke_all(self, reason: str, *, actor: str) -> int:
        self.calls.append((reason, actor))
        if self.fail:
            raise OSError("store down")
        return self.count


@dataclass
class World:
    cfg: Config
    clock: FakeClock
    inner: FakeEventBus
    bus: app.AuditedBus
    audit: FakeAuditSink
    ssh: FakeExecutor
    channel: Any
    channels: list[Any]
    tunnel: FakeTunnelController
    store: FakeConfigStore
    state: app.BridgeStateService
    book: app.ApprovalBook
    decide: app.DecideApproval
    bridge: app.SetBridgeState
    panic: app.Panic
    idle: app.IdleMonitor
    execute: app.ExecuteCommand
    facade: app.BridgeFacade
    status: app.Status
    metrics: app.Metrics
    cache: app.StatusCache
    oauth: FakeOAuth
    unit_stops: list[int] = field(default_factory=list)

    def events(self, cls: type) -> list[Any]:
        return [e for e in self.inner.published if isinstance(e, cls)]

    def audited(self) -> list[str]:
        return [r.event_type for r in self.audit.records]

    async def request_id(self) -> str:
        for _ in range(500):
            reqs = [r for c in self.channels for r in getattr(c, "requests", [])]
            if reqs:
                return reqs[0].approval_id
            await asyncio.sleep(0)
        raise AssertionError("no approval requested")


BOOT = "boot-1"


def make_world(tmp_path: Path, *, cfg: Config | None = None, enabled: bool = True, channels: Sequence[ApprovalChannel] | None = None,
               ssh: FakeExecutor | None = None, audit_fail: bool = False, wait_s: float = 5.0, executor_on: bool = True,
               oauth: FakeOAuth | None = None) -> World:
    cfg = cfg or make_cfg()
    clock = FakeClock()
    inner = FakeEventBus()
    audit = FakeAuditSink(clock, fail=audit_fail)
    bus = app.AuditedBus(inner, audit)
    ssh = ssh or FakeExecutor(tuple(cfg.aliases), on=executor_on and enabled)
    oauth = oauth or FakeOAuth()
    chans = list(channels) if channels is not None else [FakeApprovalChannel("cli", clock)]
    tunnel = FakeTunnelController()
    store = FakeConfigStore(cfg, tmp_path)
    store.write_state({"enabled": enabled, "panic_locked": False, "boot_id": BOOT})
    state = app.BridgeStateService(store)
    book = app.ApprovalBook(clock)
    decide = app.DecideApproval(book=book, clock=clock, bus=bus)
    bridge = app.SetBridgeState(store=store, clock=clock, bus=bus, tunnel=tunnel, hostname=cfg.tunnel.hostname,
                                cancel_pending=decide.cancel_all, executor=ssh, oauth=oauth,  # type: ignore[arg-type]
                                revoke_on_off=cfg.bridge.revoke_on_off, boot_id=lambda: BOOT)
    unit_stops: list[int] = []

    async def stop_units() -> None:
        unit_stops.append(1)
    panic = app.Panic(store=store, clock=clock, bus=bus, tunnel=tunnel, hostname=cfg.tunnel.hostname,
                      cancel_pending=decide.cancel_all, executor=ssh, stop_executor_units=stop_units, oauth=oauth)  # type: ignore[arg-type]
    idle = app.IdleMonitor(idle_minutes=cfg.bridge.idle_auto_off_minutes, clock=clock, state=state,
                           pending_count=book.pending_count, disable=lambda a: bridge.disable(actor=a, reason="idle"))
    use_approval = cfg.approval.mode != "none"
    approvals = app.RequestApproval(ttl_s=cfg.approval.ttl_s, channels=chans, clock=clock, bus=bus, book=book, decide=decide)
    execute = app.ExecuteCommand(cfg=cfg, clock=clock, bus=bus, ssh=ssh, state=state, idle=idle, wait_s=wait_s,
                                 **({"book": book, "approvals": approvals, "decide": decide} if use_approval else {}))
    metrics, cache = app.Metrics(), app.StatusCache()
    app.wire(bus, metrics=metrics, cache=cache, idle=idle)
    status = app.Status(state=state, cache=cache, metrics=metrics, pending=book.pending_count, tunnel=tunnel, audit=audit, executor=ssh)  # type: ignore[arg-type]
    facade = app.BridgeFacade(cfg=cfg, execute=execute, state=state, status=status, idle=idle)
    return World(cfg, clock, inner, bus, audit, ssh, chans[0] if chans else None, chans, tunnel, store, state, book,
                 decide, bridge, panic, idle, execute, facade, status, metrics, cache, oauth, unit_stops)
