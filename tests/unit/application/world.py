"""Test harness: the application layer wired with the shared fakes (no adapters)."""
from __future__ import annotations

import asyncio
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from csb import application as app
from csb.config.schema import AliasCfg, ApprovalCfg, BridgeCfg, Config, ServerCfg
from csb.ports import AccessClaims, ApprovalChannel, ApprovalDecision, ApprovalRequest, SshResult
from tests.fakes.ports import (
    FakeApprovalChannel,
    FakeAuditSink,
    FakeClock,
    FakeConfigStore,
    FakeEventBus,
    FakeNotifier,
    FakeSshExecutor,
    FakeTunnelController,
)
from tests.fakes.samples import EMAIL, HOST_FP, HOST_KEY, ISSUER, T0, sample_config

GOOD_IP = "198.51.100.7"


def alias(cidr: str = "198.51.100.7/32", **kw: Any) -> AliasCfg:
    return AliasCfg(host="web.example.com", user="deploy", host_key_fingerprint=HOST_FP, host_key=HOST_KEY,
                    egress_cidrs=(cidr,), **kw)


def make_cfg(*, rate: int = 20, concurrent: int = 2, ttl: int = 10, idle_min: int = 1) -> Config:
    return sample_config(
        server=ServerCfg(rate_limit_per_min=rate, max_concurrent=concurrent),
        approval=ApprovalCfg(channels=("cli",), ttl_s=ttl),
        bridge=BridgeCfg(idle_auto_off_minutes=idle_min),
        aliases={"web-1": alias(), "open-1": alias(read_without_approval=True), "bad-egress": alias("203.0.113.9/32")},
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


class GatedSsh(FakeSshExecutor):
    """run() blocks until `gate` is set (concurrency tests)."""

    def __init__(self) -> None:
        super().__init__(known=("web-1", "open-1", "bad-egress"))
        self.gate = asyncio.Event()

    async def run(self, req: Any) -> SshResult:
        await self.gate.wait()
        return await super().run(req)


class FailingSsh(FakeSshExecutor):
    async def run(self, req: Any) -> SshResult:
        from csb.errors import SshTimeoutError
        raise SshTimeoutError("boom")


@dataclass
class World:
    cfg: Config
    clock: FakeClock
    inner: FakeEventBus
    bus: app.AuditedBus
    audit: FakeAuditSink
    ssh: FakeSshExecutor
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
    notifier: FakeNotifier
    metrics: app.Metrics
    cache: app.StatusCache
    revoked: list[int] = field(default_factory=list)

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


def make_world(tmp_path: Path, *, cfg: Config | None = None, enabled: bool = True, channels: Sequence[ApprovalChannel] | None = None,
               ssh: FakeSshExecutor | None = None, audit_fail: bool = False, wait_s: float = 5.0,
               egress_ip: str | None = GOOD_IP, grant_channels: Sequence[str] = ("cli",),
               allow_inline: Callable[[str], bool] = lambda alias: False) -> World:
    cfg = cfg or make_cfg()
    clock = FakeClock()
    inner = FakeEventBus()
    audit = FakeAuditSink(clock, fail=audit_fail)
    bus = app.AuditedBus(inner, audit)
    ssh = ssh or FakeSshExecutor(known=("web-1", "open-1", "bad-egress"))
    chans = list(channels) if channels is not None else [FakeApprovalChannel("cli", clock)]
    tunnel = FakeTunnelController()
    store = FakeConfigStore(cfg, tmp_path)
    store.write_state({"enabled": enabled, "panic_locked": False})
    state = app.BridgeStateService(store)
    book = app.ApprovalBook(clock)
    decide = app.DecideApproval(book=book, clock=clock, bus=bus)
    bridge = app.SetBridgeState(store=store, clock=clock, bus=bus, tunnel=tunnel, hostname=cfg.tunnel.hostname,
                                cancel_pending=decide.cancel_all)
    revoked: list[int] = []
    panic = app.Panic(store=store, clock=clock, bus=bus, tunnel=tunnel, hostname=cfg.tunnel.hostname,
                      cancel_pending=decide.cancel_all, revoke_key=lambda: revoked.append(1), aliases=sorted(cfg.aliases))
    idle = app.IdleMonitor(idle_minutes=cfg.bridge.idle_auto_off_minutes, clock=clock, state=state,
                           pending_count=book.pending_count, disable=lambda a: bridge.disable(actor=a))
    approvals = app.RequestApproval(ttl_s=cfg.approval.ttl_s, channels=chans, clock=clock, bus=bus, book=book, decide=decide,
                                   grant_channels=grant_channels, allow_inline=allow_inline)

    async def ip(_: str, __: AliasCfg) -> str | None:
        return egress_ip

    execute = app.ExecuteCommand(cfg=cfg, clock=clock, bus=bus, ssh=ssh, state=state, book=book, approvals=approvals,
                                 decide=decide, idle=idle, egress_ip=ip, wait_s=wait_s)
    metrics, cache, notifier = app.Metrics(), app.StatusCache(), FakeNotifier()
    app.wire(bus, notify=app.NotifySubscriber([notifier], clock, cfg.policy.redact_patterns, cfg.audit.max_arg_chars),
             metrics=metrics, cache=cache, idle=idle)
    status = app.Status(state=state, cache=cache, metrics=metrics, pending=book.pending_count, tunnel=tunnel, audit=audit)
    facade = app.BridgeFacade(cfg=cfg, execute=execute, state=state, status=status, idle=idle)
    return World(cfg, clock, inner, bus, audit, ssh, chans[0] if chans else None, chans, tunnel, store, state, book,
                 decide, bridge, panic, idle, execute, facade, status, notifier, metrics, cache, revoked)
