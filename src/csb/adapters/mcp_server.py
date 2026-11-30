"""MCP server adapter: official SDK, streamable HTTP, 127.0.0.1 only, per-request JWT verification.
Tools delegate to a ToolFacade (application layer); no use-case logic here."""
from __future__ import annotations

import json
from typing import Any, Awaitable, Callable, Literal, Mapping, Protocol, Sequence

import uvicorn
from mcp.server.fastmcp import Context, FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from starlette.applications import Starlette
from starlette.types import ASGIApp, Receive, Scope, Send

from csb.adapters.approval_elicitation import CURRENT_SESSION
from csb.config.schema import AuthCfg, ServerCfg
from csb.errors import AccessDeniedError, ConfigError, CsbError
from csb.events import AccessDenied
from csb.ports import AccessClaims, AccessVerifier, Clock

CLAIMS_KEY = "csb.claims"
LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost"})


class ToolFacade(Protocol):
    """Implemented by the application layer; claims are the verified caller."""
    async def execute(self, *, tool: Literal["ssh_read", "ssh_exec"], alias: str,
                      argv: tuple[str, ...], reason: str | None, caller: AccessClaims) -> Mapping[str, Any]: ...
    async def poll(self, *, approval_id: str, caller: AccessClaims) -> Mapping[str, Any]: ...
    async def list_aliases(self, *, caller: AccessClaims) -> Sequence[Mapping[str, Any]]: ...
    async def status(self, *, caller: AccessClaims) -> Mapping[str, Any]: ...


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
                 clock: Clock, publish: Publish | None = None) -> None:
        self.app, self.verifier, self.extract = app, verifier, extract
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
        if _host_only(headers.get("host", "")) not in self.hosts:
            await self._deny(scope, send, 421, "access_denied", None, "misdirected")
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
        except Exception:  # anything unexpected => deny
            await self._deny(scope, send, 401, "invalid_token", None, "unauthorized")
            return
        scope["state"] = {**scope.get("state", {}), CLAIMS_KEY: claims}
        scope[CLAIMS_KEY] = claims
        await self.app(scope, receive, send)

    async def _deny(self, scope: Scope, send: Send, status: int, code: str,
                    email: str | None, msg: str) -> None:
        if self.publish is not None:
            client = scope.get("client")
            try:
                await self.publish(AccessDenied(at=self.clock.now(), reason_code=code,
                                                remote_addr=client[0] if client else None, email=email))
            except Exception:
                pass  # audit/notify failure must not open the gate
        await _respond(send, status, msg)


async def _respond(send: Send, status: int, msg: str) -> None:
    body = json.dumps({"error": msg}).encode()
    hdrs = [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]
    if status == 401:
        hdrs.append((b"www-authenticate", b"Bearer"))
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
    try:
        return await call(caller)
    except CsbError as exc:
        raise ToolError(f"{exc.code}: {exc}") from exc
    finally:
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
        return await _run(ctx, lambda c: facade.execute(  # type: ignore[no-any-return,arg-type,return-value]
            tool="ssh_read", alias=alias, argv=tuple(argv), reason=None, caller=c))

    @mcp.tool(name="ssh_exec", annotations=ToolAnnotations(destructiveHint=True, readOnlyHint=False))
    async def ssh_exec(alias: str, argv: list[str], ctx: Context,  # type: ignore[type-arg]
                       reason: str | None = None) -> dict[str, Any]:
        return await _run(ctx, lambda c: facade.execute(  # type: ignore[no-any-return,arg-type,return-value]
            tool="ssh_exec", alias=alias, argv=tuple(argv), reason=reason, caller=c))

    @mcp.tool(name="ssh_poll")
    async def ssh_poll(approval_id: str, ctx: Context) -> dict[str, Any]:  # type: ignore[type-arg]
        return await _run(ctx, lambda c: facade.poll(approval_id=approval_id, caller=c))  # type: ignore[no-any-return,arg-type,return-value]

    @mcp.tool(name="bridge_status", annotations=ToolAnnotations(readOnlyHint=True))
    async def bridge_status(ctx: Context) -> dict[str, Any]:  # type: ignore[type-arg]
        return await _run(ctx, lambda c: facade.status(caller=c))  # type: ignore[no-any-return,arg-type,return-value]

    return mcp


def build_app(facade: ToolFacade, *, server: ServerCfg, auth: AuthCfg, verifier: AccessVerifier,
              extract: Callable[[Mapping[str, str]], str | None], public_hostname: str,
              clock: Clock, publish: Publish | None = None) -> Starlette:
    app = build_mcp(facade, server, public_hostname).streamable_http_app()
    app.add_middleware(AuthMiddleware, verifier=verifier, extract=extract,
                       public_hostname=public_hostname, clock=clock, publish=publish)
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
