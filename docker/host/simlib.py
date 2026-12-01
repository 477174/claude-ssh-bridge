"""MCP client + real OAuth/TOTP dance over HTTP (plays Claude + the owner's authenticator). Runs in the same container as the bridge
(it listens on 127.0.0.1 only)."""
import asyncio
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import struct
import subprocess
import time
import urllib.parse

import httpx
from mcp import ClientSession, types
from mcp.client.streamable_http import streamablehttp_client

HOST = os.environ.get("CSB_HOST", "csb.e2e.test")
ISSUER = f"https://{HOST}"
RESOURCE = f"{ISSUER}/mcp"
BASE = "http://127.0.0.1:8765"  # loopback listener; metadata URLs are rewritten to it, Host header kept
CB = os.environ.get("CSB_CB", "https://claude.ai/api/mcp/auth_callback")
URL = f"{BASE}/mcp"
TOTP_B32 = {"v": ""}  # set by the scenario once the wizard enrolled
_last = {"step": 0}


def csb(*args: str, input: str | None = None) -> subprocess.CompletedProcess:
    """`csb ...` as root (the owner/admin)."""
    return subprocess.run(["csb", *args], capture_output=True, text=True, timeout=120, check=False, input=input)


def lb(url: str) -> str:
    return url.replace(ISSUER, BASE, 1)


def hotp(secret: bytes, counter: int) -> str:
    d = hmac.new(secret, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = d[-1] & 15
    return f"{(struct.unpack('>I', d[o:o + 4])[0] & 0x7FFFFFFF) % 10**6:06d}"


def secret() -> bytes:
    return base64.b32decode(TOTP_B32["v"])


async def good_code() -> str:
    """Valid TOTP for a step strictly greater than any previously used one (the server rejects replays)."""
    now = int(time.time() // 30)
    s = max(now, _last["step"] + 1)
    if s - now > 1:
        await asyncio.sleep((s - 1) * 30 - time.time() + 0.5)
    _last["step"] = s
    return hotp(secret(), s)


def http() -> httpx.AsyncClient:
    return httpx.AsyncClient(headers={"Host": HOST}, follow_redirects=False, timeout=15)


def pkce() -> tuple[str, str]:
    v = secrets.token_urlsafe(48)
    return v, base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()


async def discover(h: httpx.AsyncClient) -> dict:
    r = await h.post(f"{BASE}/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                     headers={"Accept": "application/json, text/event-stream"})
    assert r.status_code == 401, r.status_code
    m = re.search(r'resource_metadata="([^"]+)"', r.headers.get("www-authenticate", ""))
    assert m, r.headers.get("www-authenticate")
    prm = (await h.get(lb(m.group(1)))).json()
    assert prm["resource"] == RESOURCE and prm["authorization_servers"] == [ISSUER], prm
    meta = (await h.get(f"{lb(prm['authorization_servers'][0])}/.well-known/oauth-authorization-server")).json()
    assert meta["issuer"] == ISSUER and meta["code_challenge_methods_supported"] == ["S256"], meta
    return {k: lb(v) if isinstance(v, str) else v for k, v in meta.items()}


async def register(h, meta, redirect: str = CB) -> httpx.Response:
    return await h.post(meta["registration_endpoint"], json={
        "client_name": "e2e-claude", "redirect_uris": [redirect], "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"], "token_endpoint_auth_method": "none", "scope": "csb"})


def _form(html: str, field: str) -> str:
    m = re.search(rf'name="{field}" value="([^"]*)"', html)
    assert m, f"no {field} in page"
    return m.group(1)


async def dance(h=None, code: str | None = None) -> dict:
    """discovery -> DCR -> /authorize -> login page -> TOTP -> redirect with code -> token. NO consent step exists."""
    own = h is None
    h = h or http()
    try:
        meta = await discover(h)
        r = await register(h, meta)
        assert r.status_code == 201, (r.status_code, r.text)
        cid = r.json()["client_id"]
        v, ch = pkce()
        q = {"response_type": "code", "client_id": cid, "redirect_uri": CB, "code_challenge": ch, "code_challenge_method": "S256",
             "state": "st", "scope": "csb", "resource": RESOURCE}
        r = await h.get(meta["authorization_endpoint"], params=q)
        assert r.status_code == 302 and "/login?txn=" in r.headers["location"], (r.status_code, r.text[:200])
        page = await h.get(lb(r.headers["location"]))
        assert page.status_code == 200, page.status_code
        txn, csrf = _form(page.text, "txn"), _form(page.text, "csrf")
        r = await h.post(f"{BASE}/login", data={"txn": txn, "csrf": csrf, "code": code or await good_code()})
        assert r.status_code == 302, (r.status_code, r.text[:300])  # straight to the redirect: no consent / wait page
        loc = r.headers["location"]
        assert loc.startswith(CB + "?"), loc
        qs = urllib.parse.parse_qs(urllib.parse.urlsplit(loc).query)
        t = await h.post(meta["token_endpoint"], data={"grant_type": "authorization_code", "code": qs["code"][0], "redirect_uri": CB,
                                                       "client_id": cid, "code_verifier": v, "resource": RESOURCE})
        assert t.status_code == 200, (t.status_code, t.text)
        j = t.json()
        return {"access_token": j["access_token"], "refresh_token": j["refresh_token"], "client_id": cid, "meta": meta}
    finally:
        if own:
            await h.aclose()


async def mcp_status(tok: str | None) -> int:
    body = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "sim", "version": "0"}}}
    hdr = {"Accept": "application/json, text/event-stream", **({"Authorization": f"Bearer {tok}"} if tok else {})}
    async with http() as h:
        try:
            return (await h.post(f"{BASE}/mcp", json=body, headers=hdr)).status_code
        except httpx.HTTPError:
            return 0  # connection refused


class Decider:
    """Elicitation callback (informational only): records the prompts it saw."""

    def __init__(self) -> None:
        self.prompts: list[str] = []

    async def __call__(self, context, params: types.ElicitRequestParams):
        self.prompts.append(params.message)
        return types.ElicitResult(action="accept", content={"decision": "approve"})


class Result:
    def __init__(self, r: types.CallToolResult) -> None:
        self.is_error = bool(r.isError)
        self.text = "".join(c.text for c in r.content if getattr(c, "type", "") == "text")
        try:
            self.data = json.loads(self.text)
        except ValueError:
            self.data = {}

    def has(self, code: str) -> bool:
        return code in self.text


class Client:
    def __init__(self, tok: str) -> None:
        self.tok, self.decider = tok, Decider()

    async def __aenter__(self):
        self._h = streamablehttp_client(URL, headers={"Authorization": f"Bearer {self.tok}"})
        r, w, _ = await self._h.__aenter__()
        self._s = ClientSession(r, w, elicitation_callback=self.decider)
        await self._s.__aenter__()
        await self._s.initialize()
        return self

    async def __aexit__(self, *a):
        await self._s.__aexit__(*a)
        await self._h.__aexit__(*a)

    async def call(self, tool: str, **args) -> Result:
        return Result(await self._s.call_tool(tool, args))


async def call_once(tok: str, tool: str, **args) -> Result:
    async with Client(tok) as c:
        return await c.call(tool, **args)


async def with_cli_approval(tok: str, tool: str, **args) -> Result:
    """Start the call, find the pending approval via `csb pending --json`, approve it ONLY with the CLI (`csb approve`)."""
    async with Client(tok) as c:
        task = asyncio.create_task(c.call(tool, **args))
        aid = None
        for _ in range(60):
            p = csb("--json", "pending")
            if p.returncode == 0:
                try:
                    rows = json.loads(p.stdout.strip().splitlines()[-1])["data"]
                except (ValueError, KeyError, IndexError):
                    rows = []
                if rows:
                    aid = rows[0]["approval_id"]
                    break
            await asyncio.sleep(0.5)
        assert aid, "no pending approval appeared"
        p = csb("approve", "--yes", aid)
        assert p.returncode == 0, p.stderr + p.stdout
        return await asyncio.wait_for(task, 60)
