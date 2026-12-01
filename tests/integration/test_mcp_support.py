"""Shared helpers (no tests): local JWT minting, JWKS, fake facade, in-process server."""
from __future__ import annotations

import asyncio
import contextlib
import json
import socket
import time
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Any

import httpx
import jwt
import uvicorn
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route

from csb.adapters.jwks_verifier import build_verifier, token_extractor
from csb.adapters.mcp_server import build_app
from csb.config.schema import AuthCfg, ServerCfg
from csb.ports import AccessClaims

ISS = "https://idp.example.com/"
AUD = "aud-tag-1"
EMAIL = "me@example.com"
TEAM = "myteam.cloudflareaccess.com"


class Keys:
    def __init__(self, kid: str = "k1", kind: str = "rsa") -> None:
        self.kid, self.kind = kid, kind
        if kind == "rsa":
            self.private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            self.alg = "RS256"
        else:
            self.private = ec.generate_private_key(ec.SECP256R1())
            self.alg = "ES256"

    def jwk(self) -> dict[str, Any]:
        d = json.loads(jwt.algorithms.get_default_algorithms()[self.alg].to_jwk(self.private.public_key()))
        d.update(kid=self.kid, use="sig", alg=self.alg)
        return d

    def mint(self, *, iss: str = ISS, aud: Any = AUD, email: str | None = EMAIL, exp_in: int = 300,
             nbf_in: int | None = None, alg: str | None = None, extra: dict[str, Any] | None = None,
             kid: str | None = "default") -> str:
        now = int(time.time())
        claims: dict[str, Any] = {"iss": iss, "aud": aud, "sub": "sub-1", "iat": now, "exp": now + exp_in}
        if email is not None:
            claims["email"] = email
        if nbf_in is not None:
            claims["nbf"] = now + nbf_in
        claims.update(extra or {})
        k = self.kid if kid == "default" else kid
        headers = {"kid": k} if k is not None else {}
        return jwt.encode(claims, self.private, algorithm=alg or self.alg, headers=headers)


def jwks_doc(*keys: Keys) -> dict[str, Any]:
    return {"keys": [k.jwk() for k in keys]}


def auth_cfg(provider: str = "oidc_jwt", jwks_url: str = "https://idp.example.com/jwks", **kw: Any) -> AuthCfg:
    base: dict[str, Any] = {"provider": provider, "allowed_emails": ("Me@Example.com",), "audience": AUD}
    if provider == "cloudflare_access":
        base["team_domain"] = TEAM
    else:
        base.update(issuer=ISS, jwks_url=jwks_url)
    base.update(kw)
    return AuthCfg(**base)


def mock_client(doc_fn: Any, calls: list[str] | None = None) -> httpx.AsyncClient:
    """doc_fn() -> dict (JWKS) or raises/returns httpx.Response."""
    def handler(req: httpx.Request) -> httpx.Response:
        if calls is not None:
            calls.append(str(req.url))
        out = doc_fn()
        return out if isinstance(out, httpx.Response) else httpx.Response(200, json=out)
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


class FakeClock:
    def __init__(self) -> None:
        self.t = datetime(2030, 1, 1, tzinfo=UTC)

    def now(self) -> datetime:
        return datetime.now(UTC)

    def monotonic(self) -> float:
        return time.monotonic()

    async def sleep(self, seconds: float) -> None:
        await asyncio.sleep(seconds)


class FakeFacade:
    def __init__(self) -> None:
        self.calls: list[tuple[str, Any]] = []

    async def execute(self, *, tool: str, alias: str, argv: tuple[str, ...], reason: str | None,
                      caller: AccessClaims) -> dict[str, Any]:
        self.calls.append((tool, (alias, argv, reason, caller.email)))
        return {"status": "ok", "exit_status": 0, "stdout": "hi", "stderr": "", "truncated": False}

    async def poll(self, *, approval_id: str, caller: AccessClaims) -> dict[str, Any]:
        self.calls.append(("poll", approval_id))
        return {"status": "pending", "approval_id": approval_id}

    async def list_aliases(self, *, caller: AccessClaims) -> list[dict[str, Any]]:
        return [{"alias": "web-1", "host": "web.example.com", "read_patterns": []}]

    async def status(self, *, caller: AccessClaims) -> dict[str, Any]:
        return {"enabled": True, "pending": 0}


def free_socket() -> socket.socket:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    return s


@contextlib.asynccontextmanager
async def serve_asgi(app: Any) -> AsyncIterator[int]:
    sock = free_socket()
    port = sock.getsockname()[1]
    srv = uvicorn.Server(uvicorn.Config(app, log_level="error", lifespan="on"))
    task = asyncio.create_task(srv.serve(sockets=[sock]))
    for _ in range(200):
        if srv.started:
            break
        await asyncio.sleep(0.02)
    try:
        yield port
    finally:
        srv.should_exit = True
        await task


def jwks_app(state: dict[str, Any]) -> Starlette:
    async def jwks(_: Any) -> JSONResponse:
        if state.get("down"):
            return JSONResponse({"error": "down"}, status_code=503)
        return JSONResponse(state["doc"])
    return Starlette(routes=[Route("/jwks", jwks)])


@contextlib.asynccontextmanager
async def mcp_stack(keys: Keys, facade: FakeFacade | None = None, *, published: list[Any] | None = None,
                    clock: FakeClock | None = None, **auth_kw: Any) -> AsyncIterator[tuple[str, FakeFacade, dict[str, Any]]]:
    """Real JWKS HTTP server + real MCP app. Yields (mcp_url, facade, jwks_state)."""
    facade = facade or FakeFacade()
    state: dict[str, Any] = {"doc": jwks_doc(keys)}
    async with serve_asgi(jwks_app(state)) as jport:
        cfg = auth_cfg(jwks_url=f"http://127.0.0.1:{jport}/jwks", **auth_kw)
        verifier = build_verifier(cfg)

        async def pub(ev: Any) -> None:
            if published is not None:
                published.append(ev)

        host_port = free_socket()
        sport = host_port.getsockname()[1]
        host_port.close()
        app = build_app(facade, server=ServerCfg(port=sport if sport >= 1024 else 8765), auth=cfg,
                        verifier=verifier, extract=token_extractor(cfg), public_hostname="csb.example.com",
                        clock=clock or FakeClock(), publish=pub)
        async with serve_asgi(app) as port:
            yield f"http://127.0.0.1:{port}/mcp", facade, state
