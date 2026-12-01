"""H2: only grant channels resolve an approval; inline (elicitation) needs both flags; deny from anywhere; budget."""
from __future__ import annotations

import asyncio
from datetime import timedelta

import pytest

from csb import application as app
from csb import events as ev
from csb.adapters.approval_elicitation import render_message
from csb.errors import RateLimitedError
from csb.ports import ApprovalDecision, ApprovalRequest
from tests.fakes.ports import FakeApprovalChannel, FakeClock, FakeEventBus

EMAIL = "me@example.com"


class Answer:
    """Channel answering immediately."""

    def __init__(self, name: str, verdict: str, delay: float = 0.0) -> None:
        self.name, self.verdict, self.delay, self.cancelled = name, verdict, delay, []

    async def request(self, req: ApprovalRequest) -> ApprovalDecision:
        await asyncio.sleep(self.delay)
        return ApprovalDecision(req.approval_id, req.request_hash, self.verdict, self.name, "x")  # type: ignore[arg-type]

    async def cancel(self, approval_id: str) -> None:
        self.cancelled.append(approval_id)


def build(channels, *, grant=("cli",), inline=False):
    clock, bus = FakeClock(), FakeEventBus()
    book = app.ApprovalBook(clock)
    decide = app.DecideApproval(book=book, clock=clock, bus=bus)
    ra = app.RequestApproval(ttl_s=10, channels=channels, clock=clock, bus=bus, book=book, decide=decide,
                             grant_channels=grant, allow_inline=lambda alias: inline)
    return ra, book, bus, clock


async def open_(ra, caller=EMAIL):
    return await ra.open(request_id="r1", alias="web-1", argv=("ls",), tool="ssh_exec", caller_email=caller, reason="why")


async def settle(e, n=50):
    for _ in range(n):
        if e.done.is_set():
            return
        await asyncio.sleep(0)


async def test_h2_elicitation_never_grants_by_default():
    eli, cli = Answer("elicitation", "granted"), FakeApprovalChannel("cli")
    ra, _book, bus, _ = build([eli, cli])
    e = await open_(ra)
    for _ in range(30):
        await asyncio.sleep(0)
    assert e.approval.state == "PENDING" and not e.done.is_set()
    ign = [x for x in bus.published if isinstance(x, ev.InlineApprovalIgnored)]
    assert len(ign) == 1 and ign[0].channel == "elicitation" and ign[0].approval_id == e.approval.approval_id
    await cli.decide(e.approval.approval_id, "granted")  # h2_cli_grants
    await settle(e)
    assert e.approval.state == "GRANTED" and e.approval.channel == "cli"


async def test_h2_elicitation_grant_channel_without_alias_flag_ignored():
    ra, _, bus, _ = build([Answer("elicitation", "granted"), FakeApprovalChannel("cli")], grant=("cli", "elicitation"), inline=False)
    e = await open_(ra)
    for _ in range(30):
        await asyncio.sleep(0)
    assert e.approval.state == "PENDING"
    assert any(isinstance(x, ev.InlineApprovalIgnored) for x in bus.published)


async def test_h2_flag_without_grant_channel_ignored():
    ra, _, _bus, _ = build([Answer("elicitation", "granted"), FakeApprovalChannel("cli")], grant=("cli",), inline=True)
    e = await open_(ra)
    for _ in range(30):
        await asyncio.sleep(0)
    assert e.approval.state == "PENDING"


async def test_h2_inline_enabled_both_flags():
    ra, _, bus, _ = build([Answer("elicitation", "granted"), FakeApprovalChannel("cli")], grant=("cli", "elicitation"), inline=True)
    e = await open_(ra)
    await settle(e)
    assert e.approval.state == "GRANTED" and e.approval.channel == "elicitation"
    assert not any(isinstance(x, ev.InlineApprovalIgnored) for x in bus.published)


async def test_h2_deny_from_any_channel():
    ra, *_ = build([Answer("elicitation", "denied"), FakeApprovalChannel("cli")])
    e = await open_(ra)
    await settle(e)
    assert e.approval.state == "DENIED"


async def test_h2_no_grant_channel_available_denies():
    ra, *_ = build([Answer("cli", "unavailable")])
    e = await open_(ra)
    await settle(e)
    assert e.approval.state == "DENIED"


async def test_h2_other_channels_cancelled_after_decision():
    cli, eli = Answer("cli", "granted"), Answer("elicitation", "unavailable", delay=5)
    ra, *_ = build([eli, cli])
    e = await open_(ra)
    await settle(e)
    assert e.approval.state == "GRANTED" and e.approval.approval_id in eli.cancelled


async def test_h2_budget_lockout():
    ra, _, _bus, clock = build([Answer("cli", "denied")])
    for _ in range(3):
        e = await open_(ra)
        await settle(e)
    with pytest.raises(RateLimitedError):
        await open_(ra)
    await open_(ra, caller="other@example.com")  # per caller
    clock.advance(301)
    await open_(ra)  # lockout over


def test_h2_elicitation_text_has_id_and_cli_hint():
    clock = FakeClock()
    req = ApprovalRequest("APPROVALID123", "f" * 64, "r1", "web-1", ("rm", "a b"), clock.now() + timedelta(seconds=60))
    msg = render_message(req)
    assert "APPROVALID123" in msg and "csb approve APPROVALID123" in msg
    assert "'a b'" in msg and '["rm", "a b"]' in msg
