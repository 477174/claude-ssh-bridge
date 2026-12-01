"""Full builtin OAuth flow over httpx ASGI transport (real service + fakes)."""
from __future__ import annotations

import pytest

from csb.events import AuthorizationGranted, TokenIssued, TokenRefreshed, TokenReuseDetected
from tests.integration.test_oauth_support import (
    BASE,
    CB,
    MCP_URL,
    form_value,
    oauth_stack,
    pkce,
    wait_url,
)

pytestmark = pytest.mark.integration


async def test_discovery_challenge_and_metadata():
    async with oauth_stack() as st:
        r = await st.mcp(None)
        assert r.status_code == 401
        www = r.headers["www-authenticate"]
        assert f'resource_metadata="{BASE}/.well-known/oauth-protected-resource/mcp"' in www and 'scope="csb"' in www
        prm = (await st.http.get(f"{BASE}/.well-known/oauth-protected-resource/mcp")).json()
        assert prm["resource"] == MCP_URL and prm["authorization_servers"] == [BASE]
        assert (await st.http.get(f"{BASE}/.well-known/oauth-protected-resource")).json() == prm
        meta = (await st.http.get(f"{BASE}/.well-known/oauth-authorization-server")).json()
        assert meta["issuer"] == BASE and meta["code_challenge_methods_supported"] == ["S256"]
        assert meta["token_endpoint_auth_methods_supported"] == ["none"]
        assert meta["client_id_metadata_document_supported"] is True and meta["authorization_response_iss_parameter_supported"] is True
        assert meta["registration_endpoint"] == f"{BASE}/register"


async def test_dcr_registers_public_client_even_if_secret_requested():
    async with oauth_stack() as st:
        r = await st.http.post(f"{BASE}/register", json={
            "client_name": "X", "redirect_uris": [CB], "token_endpoint_auth_method": "client_secret_post",
            "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"]})
        assert r.status_code == 201
        j = r.json()
        assert j["token_endpoint_auth_method"] == "none" and not j.get("client_secret")


async def test_full_flow_refresh_reuse_revoke():
    async with oauth_stack(refresh_reuse_grace_s=0) as st:
        cid, tok = await st.issue()
        assert tok["token_type"] == "Bearer" and tok["scope"] == "csb" and tok["refresh_token"]
        ok = await st.mcp(tok["access_token"])
        assert ok.status_code == 200
        # refresh rotation
        r1 = await st.token(grant_type="refresh_token", refresh_token=tok["refresh_token"], client_id=cid)
        assert r1.status_code == 200
        t2 = r1.json()
        assert t2["refresh_token"] != tok["refresh_token"]
        assert (await st.mcp(t2["access_token"])).status_code == 200
        # reuse of the rotated token => 400 and the whole grant is revoked
        r2 = await st.token(grant_type="refresh_token", refresh_token=tok["refresh_token"], client_id=cid)
        assert r2.status_code == 400 and r2.json()["error"] == "invalid_grant"
        assert (await st.mcp(t2["access_token"])).status_code == 401
        assert (await st.token(grant_type="refresh_token", refresh_token=t2["refresh_token"], client_id=cid)).status_code == 400
        kinds = {type(e) for e in st.bus.published}
        assert {AuthorizationGranted, TokenIssued, TokenRefreshed, TokenReuseDetected} <= kinds


async def test_revoke_endpoint_and_cli_revoke():
    async with oauth_stack() as st:
        cid, tok = await st.issue()
        r = await st.http.post(f"{BASE}/revoke", data={"token": tok["access_token"], "client_id": cid})
        assert r.status_code == 200
        assert (await st.mcp(tok["access_token"])).status_code == 401
        cid2, tok2 = await st.issue(name="Second")
        assert await st.svc.revoke("all", actor="test") >= 1
        assert (await st.mcp(tok2["access_token"])).status_code == 401
        unknown = await st.http.post(f"{BASE}/revoke", data={"token": "nope", "client_id": cid2})
        assert unknown.status_code == 200


async def test_cimd_client_flow():
    from csb.config.schema import CLAUDE_CLIENT_METADATA_URL as CIMD
    async with oauth_stack() as st:
        verifier, challenge = pkce()
        code = await st.full_login(CIMD, challenge)
        r = await st.token(grant_type="authorization_code", code=code, client_id=CIMD, redirect_uri=CB, code_verifier=verifier)
        assert r.status_code == 200
        assert (await st.mcp(r.json()["access_token"])).status_code == 200
        assert st.fetcher.calls == [CIMD]


async def test_login_page_content_and_wait_flow():
    async with oauth_stack() as st:
        cid = (await st.register(name="My Client")).json()["client_id"]
        _, challenge = pkce()
        txn, csrf, html = await st.open_login(cid, challenge)
        assert "csb.example.com" in html and "My Client" in html and "csb consent " in html
        assert form_value(html, "txn") == txn
        r = await st.login(txn, csrf, st.code())
        assert r.status_code == 200 and 'http-equiv="refresh"' in r.text
        assert csrf not in wait_url(r.text) and txn not in wait_url(r.text) and "csrf" not in wait_url(r.text)
        # not approved yet => still waiting
        w = await st.http.get(wait_url(r.text))
        assert w.status_code == 200


async def test_consent_denied_ends_with_access_denied_redirect():
    import re
    from urllib.parse import parse_qs, urlparse

    from csb.events import ConsentDenied
    async with oauth_stack() as st:
        cid = (await st.register()).json()["client_id"]
        _, challenge = pkce()
        txn, csrf, _ = await st.open_login(cid, challenge)
        r = await st.login(txn, csrf, st.code())
        assert r.status_code == 200
        code = re.search(r"csb consent ([A-Z0-9]{4}-[A-Z0-9]{4})", r.text).group(1)
        await st.svc.deny_consent(code, actor="test")
        w = await st.http.get(wait_url(r.text))
        assert w.status_code == 302
        q = parse_qs(urlparse(w.headers["location"]).query)
        assert q["error"] == ["access_denied"] and q["state"] == ["st1"] and "code" not in q
        assert (await st.http.get(f"{BASE}/login", params={"txn": txn})).status_code == 403
        assert any(isinstance(e, ConsentDenied) for e in st.bus.published)
