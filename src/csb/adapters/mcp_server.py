"""MCP server adapter: official SDK, streamable HTTP, 127.0.0.1 only, per-request JWT verification.
Tools delegate to the ToolFacade port (csb.ports; implemented by the application layer); no use-case logic here."""
from __future__ import annotations

import ipaddress
import json
import logging
from collections.abc import Awaitable, Callable, Collection, Mapping
from datetime import datetime
from typing import Any

import uvicorn
from mcp.server.fastmcp import Context, FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from starlette.applications import Starlette
from starlette.routing import Route
from starlette.types import ASGIApp, Receive, Scope, Send

from csb.adapters.approval_elicitation import CURRENT_REQUEST_ID, CURRENT_SESSION
from csb.config.schema import OAUTH_SCOPE, AuthCfg, ServerCfg
from csb.errors import AccessDeniedError, ConfigError, CsbError
from csb.events import AccessDenied
from csb.ports import AccessClaims, AccessVerifier, Clock, ToolFacade

CLAIMS_KEY = "csb.claims"
REMOTE_ADDR_KEY = "csb.remote_addr"  # resolved client IP (H7); read by the login adapter
LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost"})
LOOPBACK_PEERS = frozenset({"127.0.0.1", "::1"})
CF_IP_HEADER = "cf-connecting-ip"
DENY_401_INTERVAL_S = 10  # H9: at most one audited unauthenticated-401 line per remote_addr per interval
MAX_THROTTLE_KEYS = 1024
log = logging.getLogger("csb.mcp")


def resolve_remote_addr(peer: str | None, headers: Mapping[str, str], *, trust_cf_connecting_ip: bool, tunnel_provider: str) -> str | None:
    """H7: `cf-connecting-ip` is honoured ONLY from a loopback TCP peer (the local cloudflared) with provider cloudflare and the flag set,
    and only when it parses as an IP; every other case yields the TCP peer."""
    if not (trust_cf_connecting_ip and tunnel_provider == "cloudflare" and peer in LOOPBACK_PEERS):
        return peer
    try:
        return str(ipaddress.ip_address(headers.get(CF_IP_HEADER, "").strip()))
    except ValueError:
        return peer


Publish = Callable[[AccessDenied], Awaitable[None]]


def _host_only(value: str) -> str:
    v = value.strip().lower()
    if v.startswith("["):  # IPv6 literal: never allowed
        return v
    return v.rsplit(":", 1)[0] if v.count(":") == 1 else v


class AuthMiddleware:
    """Pure ASGI; verifies on EVERY http request, no caching. Fail closed."""

    def __init__(self, app: ASGIApp, *, verifier: AccessVerifier,
                 extract: Callable[[Mapping[str, str]], str | None], public_hostname: str,
                 clock: Clock, publish: Publish | None = None, public_paths: Collection[str] = (),
                 resource_metadata_url: str | None = None, trust_cf_connecting_ip: bool = False,
                 tunnel_provider: str = "none") -> None:
        self.trust_cf, self.provider = trust_cf_connecting_ip, tunnel_provider
        self._last401: dict[str, tuple[datetime | None, int]] = {}  # remote_addr -> (last audited at, suppressed since)
        self.app, self.verifier, self.extract = app, verifier, extract
        self.public_paths = frozenset(public_paths)  # exact paths served without a bearer (OAuth endpoints); Host check still applies
        self.challenge = (f'Bearer resource_metadata="{resource_metadata_url}", scope="{OAUTH_SCOPE}"'
                          if resource_metadata_url else None)
        self.hosts = LOCAL_HOSTS | {public_hostname.lower()}
        self.clock, self.publish = clock, publish

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            await self.app(scope, receive, send)
            return
        if scope["type"] != "http":  # no websockets etc.
            await _respond(send, 403, "forbidden")
            return
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope["headers"]}
        client = scope.get("client")
        scope[REMOTE_ADDR_KEY] = resolve_remote_addr(client[0] if client else None, headers, trust_cf_connecting_ip=self.trust_cf,
                                                     tunnel_provider=self.provider)
        if _host_only(headers.get("host", "")) not in self.hosts:
            await self._deny(scope, send, 421, "access_denied", None, "misdirected")
            return
        if scope.get("path") in self.public_paths:
            await self.app(scope, receive, send)
            return
        token = self.extract(headers)
        if not token:
            await self._deny(scope, send, 401, "invalid_token", None, "unauthorized")
            return
        try:
            claims = await self.verifier.verify(token)
        except CsbError as exc:
            code = "access_denied" if type(exc) is AccessDeniedError else getattr(exc, "code", "invalid_token")
            status = 403 if type(exc) is AccessDeniedError else 401
            await self._deny(scope, send, status, code, None, "unauthorized" if status == 401 else "forbidden")
            return
        except Exception:  # noqa: BLE001  # fail-closed: anything unexpected => deny
            await self._deny(scope, send, 401, "invalid_token", None, "unauthorized")
            return
        scope["state"] = {**scope.get("state", {}), CLAIMS_KEY: claims}
        scope[CLAIMS_KEY] = claims
        await self.app(scope, receive, send)

    def _audit_401(self, remote: str | None) -> int | None:
        """H9: None while the 401 line for `remote` is throttled (counted); otherwise the number of lines suppressed since the
        last audited one (carried by AccessDenied.suppressed, A9)."""
        now = self.clock.now()
        key = remote or "-"
        last, suppressed = self._last401.get(key, (None, 0))
        if last is not None and (now - last).total_seconds() < DENY_401_INTERVAL_S:
            self._last401[key] = (last, suppressed + 1)
            return None
        if suppressed:
            log.warning("suppressed %d unauthenticated 401 audit lines for %s", suppressed, key)
        if len(self._last401) >= MAX_THROTTLE_KEYS:
            self._last401.clear()
        self._last401[key] = (now, 0)
        return suppressed

    async def _deny(self, scope: Scope, send: Send, status: int, code: str,
                    email: str | None, msg: str) -> None:
        remote = scope.get(REMOTE_ADDR_KEY)
        skipped = 0 if status != 401 else self._audit_401(remote)
        if self.publish is not None and skipped is not None:
            try:
                await self.publish(AccessDenied(at=self.clock.now(), reason_code=code, remote_addr=remote, email=email,
                                                suppressed=skipped))
            except Exception:  # noqa: BLE001, S110  # fail-closed: audit/notify failure must not open the gate
                pass  # audit/notify failure must not open the gate
        www = None
        if status == 401 and self.challenge:
            www = self.challenge + (', error="invalid_token"' if self.extract(_headers(scope)) else "")
        await _respond(send, status, msg, www)


def _headers(scope: Scope) -> dict[str, str]:
    return {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope["headers"]}


async def _respond(send: Send, status: int, msg: str, www_authenticate: str | None = None) -> None:
    body = json.dumps({"error": msg}).encode()
    hdrs = [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]
    if status == 401:
        hdrs.append((b"www-authenticate", (www_authenticate or "Bearer").encode("latin-1")))
    await send({"type": "http.response.start", "status": status, "headers": hdrs})
    await send({"type": "http.response.body", "body": body})


def _caller(ctx: Context) -> AccessClaims:  # type: ignore[type-arg]
    req = ctx.request_context.request
    claims = getattr(req, "scope", {}).get(CLAIMS_KEY) if req is not None else None
    if not isinstance(claims, AccessClaims):
        raise ToolError(f"{AccessDeniedError.code}: no verified caller")
    return claims


async def _run(ctx: Context, call: Callable[[AccessClaims], Awaitable[Any]]) -> Any:  # type: ignore[type-arg]
    caller = _caller(ctx)
    tok = CURRENT_SESSION.set(ctx.session)
    rtok = CURRENT_REQUEST_ID.set(ctx.request_id)
    try:
        return await call(caller)
    except CsbError as exc:
        raise ToolError(f"{exc.code}: {exc}") from exc
    finally:
        CURRENT_REQUEST_ID.reset(rtok)
        CURRENT_SESSION.reset(tok)


def build_mcp(facade: ToolFacade, server: ServerCfg, public_hostname: str) -> FastMCP:
    if server.bind_host != "127.0.0.1":
        raise ConfigError("server must bind 127.0.0.1")
    mcp = FastMCP(
        "csb", host=server.bind_host, port=server.port, streamable_http_path=server.path,
        stateless_http=False,  # elicitation needs a stateful session (docs/contract-requests/WP4.md)
        # Host check is done by AuthMiddleware (public hostname + loopback)
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    )

    @mcp.tool(name="ssh_list_aliases", annotations=ToolAnnotations(readOnlyHint=True))
    async def ssh_list_aliases(ctx: Context) -> dict[str, Any]:  # type: ignore[type-arg]
        async def go(c: AccessClaims) -> dict[str, Any]:
            return {"aliases": list(await facade.list_aliases(caller=c))}
        return await _run(ctx, go)  # type: ignore[no-any-return]

    @mcp.tool(name="ssh_read", annotations=ToolAnnotations(readOnlyHint=True))
    async def ssh_read(alias: str, argv: list[str], ctx: Context) -> dict[str, Any]:  # type: ignore[type-arg]
        return await _run(ctx, lambda c: facade.execute(  # type: ignore[no-any-return]
            tool="ssh_read", alias=alias, argv=tuple(argv), reason=None, caller=c))

    @mcp.tool(name="ssh_exec", annotations=ToolAnnotations(destructiveHint=True, readOnlyHint=False))
    async def ssh_exec(alias: str, argv: list[str], ctx: Context,  # type: ignore[type-arg]
                       reason: str | None = None) -> dict[str, Any]:
        return await _run(ctx, lambda c: facade.execute(  # type: ignore[no-any-return]
            tool="ssh_exec", alias=alias, argv=tuple(argv), reason=reason, caller=c))

    @mcp.tool(name="ssh_poll")
    async def ssh_poll(approval_id: str, ctx: Context) -> dict[str, Any]:  # type: ignore[type-arg]
        return await _run(ctx, lambda c: facade.poll(approval_id=approval_id, caller=c))  # type: ignore[no-any-return]

    @mcp.tool(name="bridge_status", annotations=ToolAnnotations(readOnlyHint=True))
    async def bridge_status(ctx: Context) -> dict[str, Any]:  # type: ignore[type-arg]
        return await _run(ctx, lambda c: facade.status(caller=c))  # type: ignore[no-any-return]

    return mcp


def build_app(facade: ToolFacade, *, server: ServerCfg, auth: AuthCfg, verifier: AccessVerifier,
              extract: Callable[[Mapping[str, str]], str | None], public_hostname: str,
              clock: Clock, publish: Publish | None = None, oauth_routes: list[Route] | None = None,
              public_paths: Collection[str] | None = None, resource_metadata_url: str | None = None,
              trust_cf_connecting_ip: bool = False, tunnel_provider: str = "none") -> Starlette:
    app = build_mcp(facade, server, public_hostname).streamable_http_app()
    if oauth_routes:
        app.router.routes.extend(oauth_routes)
        if public_paths is None:
            public_paths = {r.path for r in oauth_routes}
    app.add_middleware(AuthMiddleware, verifier=verifier, extract=extract,
                       public_hostname=public_hostname, clock=clock, publish=publish,
                       public_paths=public_paths or (), resource_metadata_url=resource_metadata_url,
                       trust_cf_connecting_ip=trust_cf_connecting_ip, tunnel_provider=tunnel_provider)
    return app


class McpServer:
    """Runs the ASGI app with uvicorn bound to 127.0.0.1 only."""

    def __init__(self, app: Starlette, server: ServerCfg) -> None:
        if server.bind_host != "127.0.0.1":
            raise ConfigError("server must bind 127.0.0.1")
        self._srv = uvicorn.Server(uvicorn.Config(
            app, host="127.0.0.1", port=server.port, log_level="warning", access_log=False,
            server_header=False, proxy_headers=False))

    async def serve(self) -> None:
        await self._srv.serve()

    def stop(self) -> None:
        self._srv.should_exit = True
