"""O5: redirect_uri only from the exact-match allowlist (DCR, CIMD, /authorize)."""
from __future__ import annotations

import pytest

from tests.integration.test_oauth_support import oauth_stack, pkce

pytestmark = pytest.mark.integration


EVIL = "https://evil.example/cb"


@pytest.mark.parametrize("uri", [EVIL, "https://claude.ai/api/mcp/auth_callback/", "https://claude.ai.evil.example/api/mcp/auth_callback",
                                 "http://127.0.0.1:9999/cb", "https://claude.ai/*"])
async def test_dcr_rejects_non_allowlisted(uri):
    async with oauth_stack() as st:
        r = await st.register(redirect_uris=[uri])
        assert r.status_code == 400 and r.json()["error"] in ("invalid_redirect_uri", "invalid_client_metadata")


async def test_authorize_never_redirects_to_unregistered_uri():
    async with oauth_stack() as st:
        cid = (await st.register()).json()["client_id"]
        _, ch = pkce()
        r = await st.authorize(cid, challenge=ch, redirect_uri=EVIL)
        assert r.status_code == 400 and "location" not in r.headers


async def test_cimd_only_allowlisted_urls_fetched():
    async with oauth_stack() as st:
        _, ch = pkce()
        r = await st.authorize("https://evil.example/client.json", challenge=ch)
        assert r.status_code == 400 and "location" not in r.headers
        assert st.fetcher.calls == []


async def test_loopback_rejected_by_default_accepted_when_enabled():
    async with oauth_stack() as st:
        assert (await st.register(redirect_uris=["http://127.0.0.1:5555/cb"])).status_code == 400
    async with oauth_stack(allow_loopback_redirects=True) as st:
        assert (await st.register(redirect_uris=["http://127.0.0.1:5555/cb"])).status_code == 201
