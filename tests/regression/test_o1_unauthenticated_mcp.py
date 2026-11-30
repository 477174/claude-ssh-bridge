"""O1: /mcp requires a verified bearer on every request; challenge carries resource_metadata."""
from __future__ import annotations

import pytest

from tests.integration.test_oauth_support import BASE, MCP_URL, oauth_stack

pytestmark = pytest.mark.integration


async def test_no_token_challenge():
    async with oauth_stack() as st:
        r = await st.mcp(None)
        assert r.status_code == 401
        assert f'resource_metadata="{BASE}/.well-known/oauth-protected-resource/mcp"' in r.headers["www-authenticate"]
        assert "invalid_token" not in r.headers["www-authenticate"]


@pytest.mark.parametrize("tok", ["garbage", "a" * 500, "Bearer x"])
async def test_garbage_token(tok):
    async with oauth_stack() as st:
        r = await st.mcp(tok)
        assert r.status_code == 401 and 'error="invalid_token"' in r.headers["www-authenticate"]


async def test_non_bearer_scheme_and_query_token_rejected():
    async with oauth_stack() as st:
        _, tok = await st.issue()
        r = await st.http.post(MCP_URL, json={}, headers={"Authorization": f"Basic {tok['access_token']}"})
        assert r.status_code == 401
        r = await st.http.post(f"{MCP_URL}?access_token={tok['access_token']}", json={})
        assert r.status_code == 401


async def test_revoked_and_expired_tokens_rejected_every_request():
    async with oauth_stack() as st:
        _, tok = await st.issue()
        assert (await st.mcp(tok["access_token"])).status_code == 200
        st.clock.advance(st.cfg.auth.builtin.access_token_ttl_s + 1)
        assert (await st.mcp(tok["access_token"])).status_code == 401
    async with oauth_stack() as st:
        _, tok = await st.issue()
        assert (await st.mcp(tok["access_token"])).status_code == 200
        await st.svc.revoke_all("panic", actor="test")
        assert (await st.mcp(tok["access_token"])).status_code == 401


async def test_other_paths_are_not_public():
    async with oauth_stack() as st:
        assert (await st.http.get(f"{BASE}/anything")).status_code == 401
