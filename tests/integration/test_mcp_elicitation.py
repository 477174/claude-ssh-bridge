"""Elicitation approval channel against a real MCP client that supports / lacks elicitation."""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

import mcp.types as mt
import pytest
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

from csb.adapters.approval_elicitation import ElicitationChannel, render_message
from csb.adapters.mcp_server import CLAIMS_KEY  # noqa: F401
from csb.ports import ApprovalRequest
from tests.integration.test_mcp_support import FakeClock, FakeFacade, Keys, mcp_stack

pytestmark = pytest.mark.integration


def req(ttl: float = 30, argv=("systemctl", "restart", "app one"), rid="req-1") -> ApprovalRequest:
    return ApprovalRequest("ap1", "ab" * 32, rid, "prod-db", tuple(argv),
                           datetime.now(timezone.utc) + timedelta(seconds=ttl))


class ElicitFacade(FakeFacade):
    """execute() asks the channel exactly like the approval use case would."""
    def __init__(self, channel: ElicitationChannel, r: ApprovalRequest) -> None:
        super().__init__()
        self.channel, self.r, self.decision = channel, r, None

    async def execute(self, **kw):
        self.decision = await self.channel.request(self.r)
        return {"status": self.decision.verdict}


async def run(cb, r, with_cb=True):
    keys = Keys()
    chan = ElicitationChannel(FakeClock())
    facade = ElicitFacade(chan, r)
    async with mcp_stack(keys, facade) as (url, _f, _s):
        async with streamablehttp_client(url, headers={"Authorization": f"Bearer {keys.mint()}"}) as (rd, wr, _g):
            async with ClientSession(rd, wr, elicitation_callback=cb if with_cb else None) as s:
                await s.initialize()
                await s.call_tool("ssh_exec", {"alias": "prod-db", "argv": ["x"]})
    return facade.decision


def answer(action="accept", decision="approve", seen=None):
    async def cb(ctx, params):
        if seen is not None:
            seen.append(params)
        return mt.ElicitResult(action=action, content={"decision": decision} if action == "accept" else None)
    return cb


async def test_approve_shows_alias_argv_request_id_and_binds_hash():
    seen, r = [], req()
    d = await run(answer(seen=seen), r)
    assert d.verdict == "granted" and d.request_hash == r.request_hash and d.approval_id == "ap1"
    msg = seen[0].message
    assert "prod-db" in msg and "systemctl restart 'app one'" in msg and '["systemctl", "restart", "app one"]' in msg
    assert "req-1" in msg and r.request_hash[:8] in msg
    assert seen[0].requestedSchema["properties"]["decision"]["enum"] == ["approve", "deny"]


async def test_deny_decline_cancel():
    assert (await run(answer(decision="deny"), req())).verdict == "denied"
    assert (await run(answer(action="decline"), req())).verdict == "denied"
    assert (await run(answer(action="cancel"), req())).verdict == "denied"


async def test_garbage_answer_is_deny():
    assert (await run(answer(decision="APPROVE!"), req())).verdict == "denied"


async def test_client_without_elicitation_is_unavailable():
    assert (await run(None, req(), with_cb=False)).verdict == "unavailable"


async def test_timeout_expires():
    async def slow(ctx, params):
        await asyncio.sleep(5)
        return mt.ElicitResult(action="accept", content={"decision": "approve"})
    assert (await run(slow, req(ttl=0.5))).verdict == "expired"


async def test_already_expired_and_no_session():
    chan = ElicitationChannel(FakeClock())
    assert (await chan.request(req())).verdict == "unavailable"  # no MCP session in context
    await chan.cancel("nope")


def test_render_message_exact():
    m = render_message(req())
    assert "alias: prod-db" in m and "command: systemctl restart 'app one'" in m
