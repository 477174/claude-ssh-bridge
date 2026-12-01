"""Shared helpers (no tests): real OAuthServiceImpl + fakes behind the real ASGI app, driven by httpx.ASGITransport."""
from __future__ import annotations

import base64
import contextlib
import hashlib
import re
import secrets
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from html import unescape
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx

from csb.adapters.builtin_verifier import BuiltinAccessVerifier, builtin_extractor
from csb.adapters.mcp_server import build_app
from csb.adapters.oauth_http import build_oauth_routes, oauth_public_paths, resource_metadata_url
from csb.config.schema import (
    CLAUDE_CLIENT_METADATA_URL,
    CLAUDE_REDIRECT_URI,
    AuthCfg,
    BuiltinAuthCfg,
    Config,
)
from csb.ports import ClientMetadataDoc
from tests.fakes.oauth_small import FakeClientMetadataFetcher, FakeTotpVerifier
from tests.fakes.oauth_store import FakeOAuthStore
from tests.fakes.ports import FakeClock, FakeEventBus
from tests.fakes.samples import sample_config
from tests.integration.test_mcp_support import FakeFacade

HOST = "csb.example.com"
BASE = f"https://{HOST}"
CB = CLAUDE_REDIRECT_URI
MCP_URL = f"{BASE}/mcp"
INIT = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
    "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}}
MCP_HEADERS = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}


def pkce() -> tuple[str, str]:
    v = secrets.token_urlsafe(48)
    return v, base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).decode().rstrip("=")


def wait_url(page_html: str) -> str:
    return unescape(re.search(r'href="(/login/wait\?[^"]+)"', page_html).group(1))  # type: ignore[union-attr]


@dataclass
class Stack:
    app: Any
    http: httpx.AsyncClient
    svc: Any
    store: FakeOAuthStore
    totp: FakeTotpVerifier
    clock: FakeClock
    bus: FakeEventBus
    cfg: Config
    fetcher: FakeClientMetadataFetcher
    facade: FakeFacade = field(default_factory=FakeFacade)

    def code(self, advance: int = 30) -> str:
        """Fresh TOTP code; advances the virtual clock a step first so each call uses a new step."""
        self.clock.advance(advance)
        return self.totp.code_at(self.clock.now())

    async def register(self, *, redirect_uris: list[str] | None = None, name: str = "Test Client") -> httpx.Response:
        return await self.http.post(f"{BASE}/register", json={
            "client_name": name, "redirect_uris": redirect_uris or [CB], "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"]})

    async def authorize(self, client_id: str, *, challenge: str | None, redirect_uri: str = CB, state: str = "st1",
                        method: str | None = "S256", resource: str | None = None) -> httpx.Response:
        q = {"response_type": "code", "client_id": client_id, "redirect_uri": redirect_uri, "state": state}
        if challenge is not None:
            q["code_challenge"] = challenge
        if method is not None:
            q["code_challenge_method"] = method
        if resource is not None:
            q["resource"] = resource
        return await self.http.get(f"{BASE}/authorize", params=q)

    async def open_login(self, client_id: str, challenge: str, **kw: Any) -> tuple[str, str, str]:
        """-> (txn, csrf, html)"""
        r = await self.authorize(client_id, challenge=challenge, **kw)
        assert r.status_code == 302, r.text
        loc = r.headers["location"]
        assert loc.startswith(f"{BASE}/login?txn="), loc
        txn = parse_qs(urlparse(loc).query)["txn"][0]
        page = await self.http.get(loc)
        assert page.status_code == 200
        return txn, form_value(page.text, "csrf"), page.text

    async def login(self, txn: str, csrf: str, code: str) -> httpx.Response:
        return await self.http.post(f"{BASE}/login", data={"txn": txn, "csrf": csrf, "code": code})

    async def full_login(self, client_id: str, challenge: str, **kw: Any) -> str:
        """authorize -> TOTP -> (CLI consent) -> returns the authorization code."""
        txn, csrf, _html = await self.open_login(client_id, challenge, **kw)
        r = await self.login(txn, csrf, self.code())
        if r.status_code == 200:  # consent pending
            m = re.search(r"csb consent ([A-Z0-9]{4}-[A-Z0-9]{4})", r.text)
            assert m, r.text
            await self.svc.approve_consent(m.group(1), actor="test")
            r = await self.http.get(wait_url(r.text))
        assert r.status_code == 302, r.text
        q = parse_qs(urlparse(r.headers["location"]).query)
        assert q["state"] == [kw.get("state", "st1")] and q["iss"] == [BASE]
        return q["code"][0]

    async def token(self, **form: str) -> httpx.Response:
        return await self.http.post(f"{BASE}/token", data=form)

    async def issue(self, *, name: str = "Test Client") -> tuple[str, dict[str, Any]]:
        """Complete flow for a fresh DCR client -> (client_id, token response json)."""
        cid = (await self.register(name=name)).json()["client_id"]
        verifier, challenge = pkce()
        code = await self.full_login(cid, challenge)
        r = await self.token(grant_type="authorization_code", code=code, client_id=cid, redirect_uri=CB, code_verifier=verifier)
        assert r.status_code == 200, r.text
        return cid, r.json()

    async def mcp(self, token: str | None, session: str | None = None) -> httpx.Response:
        h = dict(MCP_HEADERS)
        if token:
            h["Authorization"] = f"Bearer {token}"
        if session:
            h["mcp-session-id"] = session
        return await self.http.post(MCP_URL, json=INIT, headers=h)


def form_value(html: str, name: str) -> str:
    m = re.search(rf'name="{name}" value="([^"]*)"', html)
    assert m, f"no hidden field {name}"
    return m.group(1)


def builtin_config(**over: Any) -> Config:
    over.setdefault("require_cli_consent_for_new_client", True)
    return sample_config(auth=AuthCfg(provider="builtin", builtin=BuiltinAuthCfg(**over)))


@contextlib.asynccontextmanager
async def oauth_stack(*, docs: dict[str, ClientMetadataDoc] | None = None, **builtin: Any) -> AsyncIterator[Stack]:
    from csb.application.oauth_service import OAuthServiceImpl  # WP3

    cfg = builtin_config(**builtin)
    store, totp, clock, bus = FakeOAuthStore(), FakeTotpVerifier(), FakeClock(), FakeEventBus()
    totp.enrol(label="csb", account=HOST)
    totp.mark_confirmed()
    fetcher = FakeClientMetadataFetcher(docs if docs is not None else {CLAUDE_CLIENT_METADATA_URL: ClientMetadataDoc(
        CLAUDE_CLIENT_METADATA_URL, "Claude", (CB,))})
    svc = OAuthServiceImpl(cfg, store, totp, fetcher, bus, clock)
    facade = FakeFacade()
    app = build_app(facade, server=cfg.server, auth=cfg.auth, verifier=BuiltinAccessVerifier(svc), extract=builtin_extractor,
                    public_hostname=HOST, clock=clock, oauth_routes=build_oauth_routes(svc, cfg),
                    public_paths=oauth_public_paths(svc, cfg), resource_metadata_url=resource_metadata_url(svc))
    async with app.router.lifespan_context(app), httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE) as http:
        yield Stack(app, http, svc, store, totp, clock, bus, cfg, fetcher, facade)
