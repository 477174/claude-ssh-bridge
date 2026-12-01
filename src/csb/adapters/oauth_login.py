"""Login page (TOTP) for the builtin authorization server. stdlib templates + html.escape, no JS, no external assets.
Never echoes the TOTP value, tokens or codes other than the (by-design visible) consent code."""
from __future__ import annotations

import secrets
import time
from html import escape
from typing import Any
from urllib.parse import parse_qs, quote, urlparse

from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from csb.config.schema import OAUTH_LOGIN_PATH, OAUTH_SCOPE, Config
from csb.adapters.mcp_server import REMOTE_ADDR_KEY
from csb.errors import BridgeLockedError, OAuthStoreError, TotpNotEnrolledError
from csb.ports import AuthTxn, LoginResult, OAuthService

WAIT_PATH = OAUTH_LOGIN_PATH + "/wait"
MAX_FORM_BYTES = 1024
WAIT_TTL_S = 900.0
MAX_WAITS = 1000
_CSS = ("body{font:16px system-ui,sans-serif;max-width:28rem;margin:3rem auto;padding:0 1rem}"
        "code{font-size:1.2em;background:#eee;padding:.1em .4em}input{font-size:1.2em;width:100%;box-sizing:border-box}"
        "button{font-size:1em;margin-top:1rem}.err{color:#b00020}")


def _e(v: object) -> str:
    return escape(str(v), quote=True)


def _page(title: str, body: str, head: str = "") -> str:
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">'
            f"<title>{_e(title)}</title>{head}<style>{_CSS}</style></head><body>{body}</body></html>")


def _summary(hostname: str, client_name: str, scope: str, consent_code: str | None) -> str:
    out = (f"<p>Bridge: <strong>{_e(hostname)}</strong><br>Client: <strong>{_e(client_name)}</strong><br>"
           f"Scope: <code>{_e(scope)}</code></p>")
    if consent_code:
        out += (f"<p>Approve this request on the host:<br><code>csb consent {_e(consent_code)}</code><br>"
                f"Code: <code>{_e(consent_code)}</code></p>")
    return out


def render_login(*, hostname: str, client_name: str, scope: str, txn_id: str, csrf: str,
                 consent_code: str | None = None, error: str | None = None) -> str:
    err = f'<p class="err" role="alert">{_e(error)}</p>' if error else ""
    form = (f'<form method="post" action="{_e(OAUTH_LOGIN_PATH)}"><input type="hidden" name="txn" value="{_e(txn_id)}">'
            f'<input type="hidden" name="csrf" value="{_e(csrf)}"><label>Authenticator code'
            '<input name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" '
            'maxlength="6" required autofocus></label><button type="submit">Authorize</button></form>')
    return _page("Authorize", f"<h1>Authorize access</h1>{_summary(hostname, client_name, scope, consent_code)}{err}{form}")


def render_wait(*, hostname: str, client_name: str, scope: str, wait_id: str, consent_code: str | None) -> str:
    url = f"{WAIT_PATH}?w={quote(wait_id, safe='')}"
    head = f'<meta http-equiv="refresh" content="3; url={_e(url)}">'
    body = (f"<h1>Waiting for approval</h1>{_summary(hostname, client_name, scope, consent_code)}"
            f'<p>This page refreshes automatically. <a href="{_e(url)}">Refresh</a></p>')
    return _page("Waiting", body, head)


def render_error(message: str) -> str:
    return _page("Error", f'<h1>Error</h1><p class="err">{_e(message)}</p>')


def _origin(uri: str) -> str:
    u = urlparse(uri)
    return f"{u.scheme}://{u.netloc}"


def security_headers(cfg: Config) -> dict[str, str]:
    b = cfg.auth.builtin
    origins = sorted({_origin(u) for u in b.allowed_redirect_uris})
    if b.allow_loopback_redirects:
        origins += ["http://127.0.0.1:*", "http://localhost:*"]
    form_action = " ".join(["'self'", *origins])
    return {
        "Content-Security-Policy": ("default-src 'none'; style-src 'unsafe-inline'; "
                                    f"form-action {form_action}; frame-ancestors 'none'; base-uri 'none'"),
        "X-Frame-Options": "DENY", "Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
        "X-Content-Type-Options": "nosniff",
    }


async def _read_form(request: Request) -> dict[str, str] | None:
    if not request.headers.get("content-type", "").lower().startswith("application/x-www-form-urlencoded"):
        return None
    chunks, size = [], 0
    async for part in request.stream():
        size += len(part)
        if size > MAX_FORM_BYTES:
            return None
        chunks.append(part)
    try:
        parsed = parse_qs(b"".join(chunks).decode("utf-8"), keep_blank_values=True, max_num_fields=8, strict_parsing=False)
    except (UnicodeDecodeError, ValueError):
        return None
    return {k: v[0] for k, v in parsed.items() if len(v) == 1}


def build_login_routes(service: OAuthService, cfg: Config) -> list[Route]:
    headers = security_headers(cfg)
    hostname = urlparse(service.issuer()).netloc

    def html(status: int, body: str, extra: dict[str, str] | None = None) -> Response:
        return Response(body, status_code=status, media_type="text/html", headers={**headers, **(extra or {})})

    def err(status: int, msg: str = "This login request is invalid or has expired.", extra: dict[str, str] | None = None) -> Response:
        return html(status, render_error(msg), extra)

    async def client_name(client_id: str) -> str:
        try:
            c = await service.resolve_client(client_id)
        except Exception:  # noqa: BLE001  # rendering must not fail on a CIMD hiccup
            c = None
        return c.client_name if c else "unknown client"

    waits: dict[str, tuple[str, str, float]] = {}  # opaque wait id -> (txn_id, csrf, expiry); the CSRF token never enters a URL
    by_txn: dict[str, str] = {}

    def wait_id_for(txn: AuthTxn) -> str:
        now = time.monotonic()
        for w in [w for w, (_, _, exp) in waits.items() if exp < now]:
            by_txn.pop(waits.pop(w)[0], None)
        wid = by_txn.get(txn.txn_id)
        if wid is None:
            if len(waits) >= MAX_WAITS:
                by_txn.pop(waits.pop(next(iter(waits)))[0], None)
            wid = by_txn[txn.txn_id] = secrets.token_urlsafe(24)
        waits[wid] = (txn.txn_id, txn.csrf, now + WAIT_TTL_S)
        return wid

    async def page(txn_id: str, *, wait: bool, error: str | None = None, status: int = 200) -> Response:
        txn = await service.get_login(txn_id)
        if txn is None:
            return err(400)
        if txn.consent == "denied":
            return err(403, "Access was denied on the host.")
        common: dict[str, Any] = {"hostname": hostname, "client_name": await client_name(txn.client_id), "scope": " ".join(txn.scopes) or OAUTH_SCOPE,
                      "txn_id": txn.txn_id, "csrf": txn.csrf, "consent_code": txn.consent_code if txn.consent == "pending" else None}
        if wait:
            return html(status, render_wait(hostname=hostname, client_name=common["client_name"], scope=common["scope"],
                                            wait_id=wait_id_for(txn), consent_code=common["consent_code"]))
        return html(status, render_login(error=error, **common))

    async def outcome(res: LoginResult, txn_id: str) -> Response:
        match res.status:
            case "redirect" if res.redirect_url:
                return Response(status_code=302, headers={**headers, "Location": res.redirect_url})
            case "denied" if res.redirect_url:  # OAuth: authorization ends with an access_denied redirect
                return Response(status_code=302, headers={**headers, "Location": res.redirect_url})
            case "wait_consent":
                return await page(txn_id, wait=True)
            case "invalid_code":
                return await page(txn_id, wait=False, error="Invalid code.")
            case "locked":
                ra = str(res.retry_after_s or 60)
                return err(429, "Too many attempts. Try again later.", {"Retry-After": ra})
            case _:  # expired, bad_csrf, anything unexpected
                return err(400)

    async def guarded(coro_fn) -> Response:  # type: ignore[no-untyped-def]
        try:
            return await coro_fn()  # type: ignore[no-any-return]
        except TotpNotEnrolledError:
            return err(503, "TOTP not confirmed: run `csb auth totp confirm <code>` on the host.")
        except BridgeLockedError:
            return err(503, "Bridge is locked: run `csb on` on the host.")
        except OAuthStoreError:
            return err(503, "Temporarily unavailable.")
        except Exception:  # noqa: BLE001  # fail closed, no detail
            return err(500, "Internal error.")

    async def login_get(request: Request) -> Response:
        txn = request.query_params.get("txn", "")
        return await guarded(lambda: page(txn, wait=False))

    async def login_post(request: Request) -> Response:
        form = await _read_form(request)
        if form is None or not {"txn", "csrf", "code"} <= form.keys():
            return err(400)
        txn, csrf, code = form["txn"], form["csrf"], "".join(form["code"].split())
        remote = request.scope.get(REMOTE_ADDR_KEY) or (request.client.host if request.client else None)

        async def go() -> Response:
            return await outcome(await service.submit_login(txn_id=txn, csrf=csrf, code=code, remote_addr=remote), txn)
        return await guarded(go)

    async def wait_get(request: Request) -> Response:
        entry = waits.get(request.query_params.get("w", ""))
        if entry is None or entry[2] < time.monotonic():
            return err(400)
        txn, csrf, _ = entry

        async def go() -> Response:
            return await outcome(await service.poll_login(txn, csrf), txn)
        return await guarded(go)

    return [Route(OAUTH_LOGIN_PATH, login_get, methods=["GET"]), Route(OAUTH_LOGIN_PATH, login_post, methods=["POST"]),
            Route(WAIT_PATH, wait_get, methods=["GET"])]
