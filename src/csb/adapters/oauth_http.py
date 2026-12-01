"""HTTP surface of the builtin authorization server: SDK provider adapter + routes (SDK handlers reused for
/authorize, /token, /register, /revoke) + hand-built metadata documents (plain strings: no URL normalisation of `issuer`)."""
from __future__ import annotations

import contextvars
from typing import Any
from urllib.parse import parse_qsl, quote, urlparse

from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    RefreshToken,
    RegistrationError,
    TokenError,
)
from mcp.server.auth.routes import cors_middleware, create_auth_routes
from mcp.server.auth.settings import ClientRegistrationOptions, RevocationOptions
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from pydantic import AnyHttpUrl
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from csb.adapters.mcp_server import REMOTE_ADDR_KEY
from csb.adapters.oauth_login import WAIT_PATH, build_login_routes
from csb.config.schema import (
    OAUTH_AS_METADATA_PATH,
    OAUTH_AUTHORIZE_PATH,
    OAUTH_LOGIN_PATH,
    OAUTH_PRM_PATH,
    OAUTH_REGISTER_PATH,
    OAUTH_REVOKE_PATH,
    OAUTH_SCOPE,
    OAUTH_TOKEN_PATH,
    Config,
)
from csb.errors import (
    ClientRegistrationError,
    ConfigError,
    CsbError,
    OAuthStoreError,
    TooManyPendingError,
)
from csb.ports import ClientRegistrationRequest, IssuedTokens, OAuthClient, OAuthService

_GRANTS = ["authorization_code", "refresh_token"]
RETRY_AFTER_S = 30
_REMOTE: contextvars.ContextVar[str | None] = contextvars.ContextVar("csb_authorize_remote", default=None)  # Amendment 11: H7-resolved client IP of the /authorize request
_THROTTLED: contextvars.ContextVar[list[int] | None] = contextvars.ContextVar("csb_authorize_throttled", default=None)


class CsbAuthProvider:
    """OAuthAuthorizationServerProvider[AuthorizationCode, RefreshToken, AccessToken] delegating to the OAuthService.
    All clients are public (auth method none, PKCE mandatory)."""

    def __init__(self, service: OAuthService) -> None:
        self._svc = service

    @staticmethod
    def _info(c: OAuthClient) -> OAuthClientInformationFull:
        return OAuthClientInformationFull(
            client_id=c.client_id, client_name=c.client_name, redirect_uris=list(c.redirect_uris),
            token_endpoint_auth_method="none", grant_types=list(_GRANTS), response_types=["code"], scope=OAUTH_SCOPE,
            client_id_issued_at=int(c.registered_at.timestamp()))

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        try:
            c = await self._svc.resolve_client(client_id)
        except ClientRegistrationError:
            return None
        return self._info(c) if c else None

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        req = ClientRegistrationRequest(
            client_name=client_info.client_name or "unnamed client",
            redirect_uris=tuple(str(u) for u in client_info.redirect_uris or ()),
            token_endpoint_auth_method=client_info.token_endpoint_auth_method or "none",
            grant_types=tuple(client_info.grant_types), scope=client_info.scope)
        try:
            c = await self._svc.register_client(req)
        except ClientRegistrationError as exc:
            raise RegistrationError("invalid_redirect_uri" if "redirect" in str(exc).lower() else "invalid_client_metadata",
                                    "registration rejected") from exc
        # the SDK serialises this very object: replace metadata with what the server really registered (RFC 7591 §3.2.1)
        client_info.client_id, client_info.client_secret, client_info.client_secret_expires_at = c.client_id, None, None
        client_info.token_endpoint_auth_method, client_info.scope = "none", OAUTH_SCOPE
        client_info.redirect_uris = list(c.redirect_uris)  # type: ignore[arg-type]
        client_info.client_name = c.client_name

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        stored = await self._svc.resolve_client(client.client_id or "")
        if stored is None:
            raise AuthorizeError("unauthorized_client", "unknown client")
        try:
            txn = await self._svc.begin_authorization(
                client=stored, redirect_uri=str(params.redirect_uri), explicit=params.redirect_uri_provided_explicitly,
                code_challenge=params.code_challenge, scopes=params.scopes or [OAUTH_SCOPE], state=params.state,
                resource=params.resource, remote_addr=_REMOTE.get())
        except TooManyPendingError as exc:  # H9: _Throttle429 turns the SDK's error redirect into a real 429
            flag = _THROTTLED.get()
            if flag is not None:
                flag.append(int(exc.details.get("retry_after_s", RETRY_AFTER_S)))  # type: ignore[call-overload]
            raise AuthorizeError("temporarily_unavailable", "too many pending authorizations") from exc
        except ClientRegistrationError as exc:
            raise AuthorizeError("invalid_request", "authorization request rejected") from exc
        return f"{self._svc.issuer()}{OAUTH_LOGIN_PATH}?txn={quote(txn.txn_id, safe='')}"

    async def load_authorization_code(self, client: OAuthClientInformationFull, authorization_code: str) -> AuthorizationCode | None:
        c = await self._svc.load_code(client.client_id or "", authorization_code)
        if c is None:
            return None
        return AuthorizationCode(
            code=authorization_code, scopes=list(c.scopes), expires_at=c.expires_at.timestamp(), client_id=c.client_id,
            code_challenge=c.code_challenge, redirect_uri=c.redirect_uri,
            redirect_uri_provided_explicitly=c.redirect_uri_provided_explicitly, resource=c.resource, subject="owner")

    @staticmethod
    def _token(t: IssuedTokens) -> OAuthToken:
        return OAuthToken(access_token=t.access_token, refresh_token=t.refresh_token, expires_in=t.expires_in, scope=t.scope)

    async def exchange_authorization_code(self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode) -> OAuthToken:
        try:
            return self._token(await self._svc.exchange_code(authorization_code.client_id, authorization_code.code))
        except OAuthStoreError:
            raise
        except CsbError as exc:  # unknown/used/expired code, reuse => grant revoked by the service
            raise TokenError("invalid_grant", "invalid authorization code") from exc

    async def load_refresh_token(self, client: OAuthClientInformationFull, refresh_token: str) -> RefreshToken | None:
        # No read-only peek in the service API: validation + rotation are ONE atomic step in exchange_refresh_token.
        return RefreshToken(token=refresh_token, client_id=client.client_id or "", scopes=[OAUTH_SCOPE], subject="owner")

    async def exchange_refresh_token(self, client: OAuthClientInformationFull, refresh_token: RefreshToken, scopes: list[str]) -> OAuthToken:
        try:
            return self._token(await self._svc.refresh(refresh_token.client_id, refresh_token.token, scopes))
        except OAuthStoreError:
            raise
        except CsbError as exc:  # unknown/expired/revoked/reuse/reuse_in_grace
            raise TokenError("invalid_grant", "invalid refresh token") from exc

    async def load_access_token(self, token: str) -> AccessToken | None:
        return None  # bearer verification is BuiltinAccessVerifier's job; /revoke falls through to load_refresh_token

    async def verify_token(self, token: str) -> AccessToken | None:
        return None

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        await self._svc.revoke_token(token.token)  # service accepts access or refresh tokens


def resource_metadata_url(service: OAuthService) -> str:
    """RFC 9728 §3.1: https://<host>/.well-known/oauth-protected-resource<path>"""
    return f"{service.issuer()}{OAUTH_PRM_PATH}{urlparse(service.canonical_resource()).path}"


def _prm_paths(service: OAuthService) -> list[str]:
    return [OAUTH_PRM_PATH + urlparse(service.canonical_resource()).path, OAUTH_PRM_PATH]


def oauth_public_paths(service: OAuthService, cfg: Config) -> frozenset[str]:
    paths = {OAUTH_AS_METADATA_PATH, OAUTH_AUTHORIZE_PATH, OAUTH_TOKEN_PATH, OAUTH_REVOKE_PATH, OAUTH_LOGIN_PATH, WAIT_PATH,
             *_prm_paths(service)}
    if cfg.auth.builtin.allow_dcr:
        paths.add(OAUTH_REGISTER_PATH)
    return frozenset(paths)


def _json_route(path: str, doc: dict[str, Any]) -> Route:
    async def handle(_: Request) -> Response:
        return JSONResponse(doc, headers={"Cache-Control": "public, max-age=3600"})
    return Route(path, endpoint=cors_middleware(handle, ["GET", "OPTIONS"]), methods=["GET", "OPTIONS"])


class _RequireS256:
    """RFC 7636 defaults an absent method to `plain` (the SDK to S256): this server is S256-only, so an absent/other method is rejected up front.
    ASGI wrapper (the SDK authorize endpoint is an ASGI app); the POST body is replayed to it."""

    def __init__(self, inner: Any) -> None:
        self._inner = inner

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        request = Request(scope, receive)
        body = await request.body() if request.method == "POST" else b""
        params = dict(parse_qsl(body.decode("utf-8", "replace"))) if request.method == "POST" else dict(request.query_params)
        if params.get("code_challenge_method") != "S256":
            await JSONResponse({"error": "invalid_request", "error_description": "code_challenge_method must be S256"}, status_code=400,
                               headers={"Cache-Control": "no-store"})(scope, receive, send)
            return
        sent = False

        async def replay() -> Any:
            nonlocal sent
            if sent:
                return {"type": "http.disconnect"}
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        tok = _REMOTE.set(scope.get(REMOTE_ADDR_KEY))
        try:
            await self._inner(scope, replay, send)
        finally:
            _REMOTE.reset(tok)


class _PublicClientRevoke:
    """The SDK's RevocationRequest declares `client_secret: str | None` WITHOUT a default, so a public client (RFC 7009: no secret) gets 400
    "client_secret: Field required". All our clients are public: add an empty client_secret when the form omits it (the empty value is ignored
    because no registered client has a secret)."""

    def __init__(self, inner: Any) -> None:
        self._inner = inner

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        request = Request(scope, receive)
        body = await request.body() if request.method == "POST" else b""
        if request.method == "POST" and "client_secret" not in dict(parse_qsl(body.decode("utf-8", "replace"), keep_blank_values=True)):
            body += (b"&" if body else b"") + b"client_secret="
        sent = False

        async def replay() -> Any:
            nonlocal sent
            if sent:
                return {"type": "http.disconnect"}
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        await self._inner(scope, replay, send)


class _Throttle429:
    """H9: when the provider reports TooManyPendingError the SDK answers with an error redirect; replace it by 429 + Retry-After + OAuth error body."""

    def __init__(self, inner: Any) -> None:
        self._inner = inner

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        flag: list[int] = []
        tok = _THROTTLED.set(flag)
        swallowing = False

        async def out(msg: Any) -> None:
            nonlocal swallowing
            if msg["type"] == "http.response.start" and flag:
                swallowing = True
                body = b'{"error":"temporarily_unavailable","error_description":"too many pending authorizations"}'
                await send({"type": "http.response.start", "status": 429, "headers": [
                    (b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()),
                    (b"retry-after", str(flag[0]).encode()), (b"cache-control", b"no-store")]})
                await send({"type": "http.response.body", "body": body})
            elif not swallowing:
                await send(msg)
        try:
            await self._inner(scope, receive, out)
        finally:
            _THROTTLED.reset(tok)


def _require_s256(route: Route) -> Route:
    return Route(route.path, endpoint=_Throttle429(_RequireS256(route.endpoint)), methods=sorted(route.methods or ()))


def _public_revoke(route: Route) -> Route:
    return Route(route.path, endpoint=_PublicClientRevoke(route.endpoint), methods=sorted(route.methods or ()))


def build_oauth_routes(service: OAuthService, cfg: Config) -> list[Route]:
    issuer = service.issuer()
    if not issuer.startswith("https://") or issuer.endswith("/") or urlparse(issuer).path:
        raise ConfigError("builtin OAuth issuer must be https://<host> (no path)")
    b = cfg.auth.builtin
    provider = CsbAuthProvider(service)
    sdk = create_auth_routes(
        provider, AnyHttpUrl(issuer),
        client_registration_options=ClientRegistrationOptions(enabled=b.allow_dcr, valid_scopes=[OAUTH_SCOPE], default_scopes=[OAUTH_SCOPE]),
        revocation_options=RevocationOptions(enabled=True))
    routes = [_require_s256(r) if r.path == OAUTH_AUTHORIZE_PATH else _public_revoke(r) if r.path == OAUTH_REVOKE_PATH else r
              for r in sdk if r.path != OAUTH_AS_METADATA_PATH]  # SDK metadata hardcodes client_secret_* auth methods
    as_meta: dict[str, Any] = {
        "issuer": issuer, "authorization_endpoint": issuer + OAUTH_AUTHORIZE_PATH, "token_endpoint": issuer + OAUTH_TOKEN_PATH,
        "revocation_endpoint": issuer + OAUTH_REVOKE_PATH, "scopes_supported": [OAUTH_SCOPE], "response_types_supported": ["code"],
        "grant_types_supported": list(_GRANTS), "token_endpoint_auth_methods_supported": ["none"],
        "code_challenge_methods_supported": ["S256"], "client_id_metadata_document_supported": bool(b.allowed_client_metadata_urls),
        "authorization_response_iss_parameter_supported": True}
    if b.allow_dcr:
        as_meta["registration_endpoint"] = issuer + OAUTH_REGISTER_PATH
    prm = {"resource": service.canonical_resource(), "authorization_servers": [issuer], "scopes_supported": [OAUTH_SCOPE],
           "bearer_methods_supported": ["header"], "resource_name": "csb"}
    routes.append(_json_route(OAUTH_AS_METADATA_PATH, as_meta))
    routes += [_json_route(p, prm) for p in _prm_paths(service)]
    routes += build_login_routes(service, cfg)
    return routes
