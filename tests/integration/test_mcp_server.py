"""Real MCP client <-> real server, locally generated JWKS served over HTTP."""
from __future__ import annotations

import httpx
import pytest
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

from tests.fakes.ports import FakeClock
from tests.integration.test_mcp_support import Keys, mcp_stack

pytestmark = pytest.mark.integration


def bearer(keys: Keys, **kw) -> dict[str, str]:
    return {"Authorization": f"Bearer {keys.mint(**kw)}"}


async def test_tools_listed_and_called():
    keys = Keys()
    async with (
        mcp_stack(keys) as (url, facade, _),
        streamablehttp_client(url, headers=bearer(keys)) as (r, w, _g),
        ClientSession(r, w) as s,
    ):
        await s.initialize()
        tools = {t.name: t for t in (await s.list_tools()).tools}
        assert set(tools) == {"ssh_list_aliases", "ssh_read", "ssh_exec", "ssh_poll", "bridge_status"}
        assert tools["ssh_read"].annotations.readOnlyHint is True
        assert tools["ssh_exec"].annotations.destructiveHint is True
        res = await s.call_tool("ssh_read", {"alias": "web-1", "argv": ["ls", "/tmp"]})
        assert not res.isError
        assert facade.calls[-1] == ("ssh_read", ("web-1", ("ls", "/tmp"), None, "me@example.com"))
        res = await s.call_tool("ssh_exec", {"alias": "web-1", "argv": ["id"], "reason": "x"})
        assert facade.calls[-1][0] == "ssh_exec" and facade.calls[-1][1][2] == "x"
        res = await s.call_tool("ssh_list_aliases", {})
        assert "web-1" in str(res.content)


async def test_every_request_is_verified_not_cached():
    keys = Keys()
    async with mcp_stack(keys) as (url, _f, _), httpx.AsyncClient() as c:
        body = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}}
        h = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
        ok = await c.post(url, json=body, headers={**h, **bearer(keys)})
        assert ok.status_code == 200
        sid = ok.headers.get("mcp-session-id")
        # same session id but no/expired token => still rejected
        h2 = {**h, **({"mcp-session-id": sid} if sid else {})}
        assert (await c.post(url, json=body, headers=h2)).status_code == 401
        assert (await c.post(url, json=body, headers={**h2, **bearer(keys, exp_in=-120)})).status_code == 401
        assert (await c.post(url, json=body, headers={**h2, **bearer(keys, email="x@example.com")})).status_code == 403
        assert (await c.get(url, headers=h2)).status_code == 401
        assert (await c.delete(url, headers=h2)).status_code == 401


async def test_host_header_checked():
    keys = Keys()
    async with mcp_stack(keys) as (url, _f, _), httpx.AsyncClient() as c:
        r = await c.post(url, json={}, headers={**bearer(keys), "Host": "evil.example.net"})
        assert r.status_code == 421


async def test_denied_requests_publish_access_denied():
    keys, ev, clock = Keys(), [], FakeClock()
    async with mcp_stack(keys, published=ev, clock=clock) as (url, _f, _), httpx.AsyncClient() as c:
        await c.post(url, json={})
        await c.post(url, json={}, headers=bearer(keys, aud="x"))  # same remote within the throttle window: counted, not audited
        clock.advance(11)
        await c.post(url, json={}, headers=bearer(keys, aud="x"))
    assert [e.reason_code for e in ev] == ["invalid_token", "invalid_token"] and [e.suppressed for e in ev] == [0, 1]


async def test_jwks_outage_denies_new_tokens_after_cache_cold():
    keys = Keys()
    async with mcp_stack(keys) as (url, _f, state):
        state["down"] = True
        async with httpx.AsyncClient() as c:
            assert (await c.post(url, json={}, headers=bearer(keys))).status_code == 401
