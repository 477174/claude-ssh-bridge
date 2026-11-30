"""The real mcp SDK OAuth client (OAuthClientProvider) against the builtin AS over ASGI."""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from mcp import ClientSession
from mcp.client.auth import OAuthClientProvider
from mcp.client.streamable_http import streamablehttp_client
from mcp.shared.auth import OAuthClientInformationFull, OAuthClientMetadata, OAuthToken

from csb.config.schema import CLAUDE_CLIENT_METADATA_URL, CLAUDE_REDIRECT_URI
from tests.integration.test_oauth_support import MCP_URL, Stack, form_value, oauth_stack

pytestmark = pytest.mark.integration


class MemStorage:
    def __init__(self) -> None:
        self.tokens: OAuthToken | None = None
        self.client: OAuthClientInformationFull | None = None

    async def get_tokens(self) -> OAuthToken | None:
        return self.tokens

    async def set_tokens(self, tokens: OAuthToken) -> None:
        self.tokens = tokens

    async def get_client_info(self) -> OAuthClientInformationFull | None:
        return self.client

    async def set_client_info(self, client_info: OAuthClientInformationFull) -> None:
        self.client = client_info


def provider(st: Stack, storage: MemStorage, **kw: Any) -> OAuthClientProvider:
    """redirect_handler drives the browser step (login + CLI consent) with httpx; callback_handler returns (code, state)."""
    cb: dict[str, tuple[str, str | None]] = {}

    async def redirect(url: str) -> None:
        r = await st.http.get(url)
        assert r.status_code == 302, r.text
        login_url = r.headers["location"]
        page = await st.http.get(login_url)
        txn, csrf = parse_qs(urlparse(login_url).query)["txn"][0], form_value(page.text, "csrf")
        r = await st.login(txn, csrf, st.code())
        if r.status_code == 200:
            m = re.search(r"csb consent ([A-Z0-9]{4}-[A-Z0-9]{4})", r.text)
            assert m
            await st.svc.approve_consent(m.group(1), actor="test")
            r = await st.http.get("/login/wait", params={"txn": txn, "csrf": csrf})
        assert r.status_code == 302
        q = parse_qs(urlparse(r.headers["location"]).query)
        cb["r"] = (q["code"][0], q.get("state", [None])[0])

    async def callback() -> tuple[str, str | None]:
        return cb["r"]

    meta = OAuthClientMetadata(redirect_uris=[CLAUDE_REDIRECT_URI], client_name="SDK Client",  # type: ignore[list-item]
                               grant_types=["authorization_code", "refresh_token"], response_types=["code"],
                               token_endpoint_auth_method="none", scope="csb")
    return OAuthClientProvider(MCP_URL, meta, storage, redirect_handler=redirect, callback_handler=callback, **kw)


def _no_get_stream(app: Any) -> Any:
    """httpx.ASGITransport buffers whole responses, so the client's never-ending standalone SSE GET would hold OAuthClientProvider's lock
    forever (deadlocking every later request). MCP allows a server to answer that GET with 405; do so in the harness only."""
    async def wrapped(scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] == "http" and scope["method"] == "GET" and scope["path"] == urlparse(MCP_URL).path:
            await send({"type": "http.response.start", "status": 405, "headers": [(b"allow", b"POST, DELETE")]})
            await send({"type": "http.response.body", "body": b""})
            return
        await app(scope, receive, send)
    return wrapped


def factory(st: Stack):  # type: ignore[no-untyped-def]
    def make(headers: dict[str, str] | None = None, timeout: Any = None, auth: httpx.Auth | None = None) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.ASGITransport(app=_no_get_stream(st.app)), headers=headers, timeout=timeout, auth=auth)
    return make


async def _use(st: Stack, auth: OAuthClientProvider) -> None:
    async with (streamablehttp_client(MCP_URL, httpx_client_factory=factory(st), auth=auth) as (r, w, _),
                ClientSession(r, w) as s):
        await s.initialize()
        names = {t.name for t in (await s.list_tools()).tools}
        assert "bridge_status" in names
        res = await s.call_tool("bridge_status", {})
        assert not res.isError


async def test_sdk_client_dcr_flow():
    async with oauth_stack() as st:
        storage = MemStorage()
        await _use(st, provider(st, storage))
        assert storage.tokens and storage.tokens.refresh_token
        assert storage.client and storage.client.token_endpoint_auth_method == "none"


async def test_sdk_client_cimd_flow():
    async with oauth_stack() as st:
        storage = MemStorage()
        await _use(st, provider(st, storage, client_metadata_url=CLAUDE_CLIENT_METADATA_URL))
        assert storage.client and storage.client.client_id == CLAUDE_CLIENT_METADATA_URL
        assert st.fetcher.calls[0] == CLAUDE_CLIENT_METADATA_URL


async def test_sdk_client_refreshes_expired_access_token():
    async with oauth_stack() as st:
        storage = MemStorage()
        await _use(st, provider(st, storage))
        first = storage.tokens
        st.clock.advance(st.cfg.auth.builtin.access_token_ttl_s + 5)  # server-side expiry; client's own clock unaware
        auth = provider(st, storage)
        await _use(st, auth)  # 401 -> refresh_token grant (no new login needed)
        assert storage.tokens and first and storage.tokens.access_token != first.access_token
