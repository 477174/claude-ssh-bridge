"""Builtin OAuth 2.1 authorization server: application service (docs/STUDY-OAUTH.md, docs/OAUTH-SERVICE-API.md).
Imports only domain/ports/events/errors/config.schema. Events are published AFTER the store write."""
from __future__ import annotations

import asyncio
import hmac
import logging
import secrets
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from urllib.parse import urlencode, urlsplit, urlunsplit

from csb.config.schema import OAUTH_SCOPE, Config
from csb.domain import consent as consent_dom
from csb.domain import lockout, pkce, redirects, token_lifecycle
from csb.errors import (
    AccessDeniedError,
    ClientRegistrationError,
    ConfigError,
    ConsentNotFoundError,
    InvalidTokenError,
    SessionNotFoundError,
    TooManyPendingError,
    TotpNotEnrolledError,
)
from csb.events import (
    AuthorizationGranted,
    ConsentDenied,
    ConsentRequested,
    LoginFailed,
    LoginLockedOut,
    OAuthClientRegistered,
    SessionRevoked,
    TokenIssued,
    TokenRefreshed,
    TokenReuseDetected,
)
from csb.ports import (
    AccessClaims,
    AuthCode,
    AuthTxn,
    ClientMetadataFetcher,
    ClientRegistrationRequest,
    Clock,
    EventBus,
    Grant,
    IssuedTokens,
    LoginResult,
    OAuthClient,
    OAuthStore,
    RevokeReason,
    SessionView,
    TokenRecord,
    TotpEnrolment,
    TotpVerifier,
)

log = logging.getLogger("csb.oauth")
SUBJECT = "owner"
INVALID_GRANT = "invalid_grant"
MAX_NAME = 100
DCR_WINDOW_S = 3600
STALE_CLIENT_S = 3600  # H12: a client with no grant ever and older than this is "stale"
GC_PRESSURE = 0.8  # H9: fast-GC expired txns once count reaches this fraction of the global cap
RETRY_AFTER_PENDING_S = 30


@dataclass(frozen=True, slots=True)
class ClientRow:
    """H12: row of `csb clients` / grantless rows of `csb sessions` (no secrets)."""
    client_id: str
    client_name: str
    kind: str
    created_at: datetime
    last_grant_at: datetime | None
    grants: int
    stale: bool


def _clean_name(name: str, fallback: str) -> str:
    n = "".join(ch for ch in name if ch.isprintable()).strip()[:MAX_NAME]
    return n or fallback


def _invalid_grant() -> AccessDeniedError:
    return AccessDeniedError(INVALID_GRANT)


def _eq(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


class OAuthServiceImpl:
    def __init__(self, cfg: Config, store: OAuthStore, totp: TotpVerifier, fetcher: ClientMetadataFetcher | None,
                 bus: EventBus, clock: Clock) -> None:
        self._cfg, self._b = cfg, cfg.auth.builtin
        self._store, self._totp, self._fetcher, self._bus, self._clock = store, totp, fetcher, bus, clock
        self._lock = asyncio.Lock()  # serialises CIMD first-sight and code minting

    # ---------------------------------------------------------------- identity
    def issuer(self) -> str:
        return f"https://{self._cfg.tunnel.hostname}"

    def canonical_resource(self) -> str:
        return redirects.normalize_resource(f"{self.issuer()}{self._cfg.server.path}")

    def _now(self) -> datetime:
        return self._clock.now()

    def _redirect_ok(self, uri: str) -> bool:
        return redirects.redirect_allowed(uri, self._b.allowed_redirect_uris, allow_loopback=self._b.allow_loopback_redirects)

    # ---------------------------------------------------------------- clients
    async def register_client(self, req: ClientRegistrationRequest) -> OAuthClient:
        """DCR: always a public client (auth method none)."""
        if not self._b.allow_dcr:
            raise ClientRegistrationError("dynamic client registration is disabled")
        uris = tuple(req.redirect_uris)
        if not uris or not all(self._redirect_ok(u) for u in uris):
            raise ClientRegistrationError("redirect_uri not allowed")
        now = self._now()
        if await self._store.record_registration(now, DCR_WINDOW_S) > self._b.dcr_per_hour:
            raise ClientRegistrationError("registration rate limit reached")
        if sum(1 for c in await self._store.list_clients() if c.kind == "dcr") >= self._b.max_clients:
            raise ClientRegistrationError("client limit reached")
        client = OAuthClient(client_id=str(uuid.uuid4()), client_name=_clean_name(req.client_name, "unnamed client"),
                             redirect_uris=uris, kind="dcr", registered_at=now)
        await self._store.put_client(client)
        await self._bus.publish(OAuthClientRegistered(at=now, client_id=client.client_id, client_name=client.client_name,
                                                      kind="dcr", redirect_uris=uris))
        return client

    async def resolve_client(self, client_id: str) -> OAuthClient | None:
        c = await self._store.get_client(client_id)
        if c is not None or self._fetcher is None or client_id not in self._b.allowed_client_metadata_urls:
            return c
        async with self._lock:
            c = await self._store.get_client(client_id)
            if c is not None:
                return c
            doc = await self._fetcher.fetch(client_id)  # ClientRegistrationError on failure
            if doc.client_id != client_id or not doc.redirect_uris or not all(self._redirect_ok(u) for u in doc.redirect_uris):
                raise ClientRegistrationError("client metadata rejected (id mismatch or redirect_uri not allowed)")
            now = self._now()
            c = OAuthClient(client_id=client_id, client_name=_clean_name(doc.client_name, client_id),
                            redirect_uris=tuple(doc.redirect_uris), kind="cimd", registered_at=now)
            await self._store.put_client(c)
        await self._bus.publish(OAuthClientRegistered(at=c.registered_at, client_id=c.client_id, client_name=c.client_name,
                                                      kind="cimd", redirect_uris=c.redirect_uris))
        return c

    # ---------------------------------------------------------------- authorize
    def _consent_required(self, client: OAuthClient) -> bool:
        return self._b.require_cli_consent_for_new_client and (self._b.consent_scope == "grant" or not client.consented)

    async def begin_authorization(self, *, client: OAuthClient, redirect_uri: str, explicit: bool, code_challenge: str,
                                  scopes: Sequence[str], state: str | None, resource: str | None,
                                  remote_addr: str | None = None) -> AuthTxn:
        stored = await self._store.get_client(client.client_id)
        if stored is None:
            raise ClientRegistrationError("unknown client")
        client = stored  # never trust the caller's copy (redirect_uris, consented)
        if redirect_uri not in client.redirect_uris or not self._redirect_ok(redirect_uri):
            raise ClientRegistrationError("redirect_uri not allowed")
        if not pkce.valid_challenge(code_challenge):
            raise ClientRegistrationError("invalid code_challenge")
        scopes = tuple(scopes) or (OAUTH_SCOPE,)
        if any(s != OAUTH_SCOPE for s in scopes):
            raise ClientRegistrationError("invalid scope")
        canonical = self.canonical_resource()
        if resource and (not redirects.resources_equal(resource, canonical) or resource.endswith("/") != canonical.endswith("/")):  # exact path: `/mcp/` is foreign
            raise ClientRegistrationError("resource mismatch")
        now = self._now()
        if len(await self._store.list_grants(active_only=True, now=now)) >= self._b.max_active_grants:
            raise ClientRegistrationError("too many active sessions")
        await self._check_pending_caps(client.client_id, now)
        pending = self._consent_required(client)
        txn = AuthTxn(
            txn_id=secrets.token_urlsafe(32), csrf=secrets.token_urlsafe(16), client_id=client.client_id,
            redirect_uri=redirect_uri, redirect_uri_provided_explicitly=explicit, code_challenge=code_challenge,
            scopes=scopes, state=state, resource=canonical, created_at=now,
            expires_at=now + timedelta(seconds=self._b.login_ttl_s),
            consent="pending" if pending else "not_required", consent_code=consent_dom.new_code() if pending else None, remote_addr=remote_addr)
        await self._store.put_txn(txn)
        await self._store.put_client(replace(client, last_used_at=now))
        if pending:
            await self._bus.publish(ConsentRequested(at=now, consent_request_id=uuid.uuid4().hex, client_name=client.client_name,
                                                     created_at=txn.created_at, expires_at=txn.expires_at, remote_addr=remote_addr))
        return txn

    async def _check_pending_caps(self, client_id: str, now: datetime) -> None:
        """H9: refuse (TooManyPendingError, details retry_after_s) before any txn/event is created."""
        mx, per = self._b.max_pending_txns, self._b.max_pending_txns_per_client
        n = await self._store.count_txns(now)
        if n >= mx * GC_PRESSURE:
            await self._store.delete_expired_txns(now)
            n = await self._store.count_txns(now)
        if n >= mx or await self._store.count_txns(now, client_id) >= per:
            raise TooManyPendingError("too many pending authorizations", retry_after_s=RETRY_AFTER_PENDING_S)

    async def get_login(self, txn_id: str) -> AuthTxn | None:
        return await self._store.get_txn(txn_id, self._now())

    # ---------------------------------------------------------------- login
    async def _failed(self, now: datetime, client_id: str | None, reason: str, remote_addr: str | None) -> None:
        await self._bus.publish(LoginFailed(at=now, client_id=client_id, reason=reason, remote_addr=remote_addr))  # type: ignore[arg-type]

    async def _register_failure(self, now: datetime, client_id: str) -> None:
        lc = self._b.lockout
        for key, mx, scope, cid in (("global", lc.global_max_failures, "global", None),
                                    (f"client:{client_id}", lc.client_max_failures, "client", client_id)):
            st = await self._store.get_lockout(key)
            st, locked = lockout.register_failure(st, now, max_failures=mx, window_s=lc.window_s, base_s=lc.base_s, max_s=lc.max_s)
            await self._store.put_lockout(st)
            if locked and st.locked_until is not None:
                await self._bus.publish(LoginLockedOut(at=now, scope=scope, client_id=cid, locked_until=st.locked_until, level=st.level))  # type: ignore[arg-type]

    async def _register_success(self, client_id: str) -> None:
        for key in ("global", f"client:{client_id}"):
            st = await self._store.get_lockout(key)
            if st.failures or st.level or st.locked_until:
                await self._store.put_lockout(lockout.register_success(st))

    async def _retry_after(self, client_id: str, now: datetime) -> int | None:
        waits = [lockout.retry_after(await self._store.get_lockout(k), now) for k in ("global", f"client:{client_id}")]
        return max((w for w in waits if w is not None), default=None)

    async def submit_login(self, *, txn_id: str, csrf: str, code: str, remote_addr: str | None) -> LoginResult:
        now = self._now()
        txn = await self._store.get_txn(txn_id, now)
        if txn is None:
            await self._failed(now, None, "expired", remote_addr)
            return LoginResult("expired")
        if not _eq(csrf, txn.csrf):
            await self._failed(now, txn.client_id, "bad_csrf", remote_addr)
            return LoginResult("bad_csrf")
        if not self._totp.confirmed():  # H8: no TOTP evaluation, no lockout accounting, no event; BridgeLockedError propagates when vault locked
            raise TotpNotEnrolledError("TOTP not confirmed: run `csb auth totp confirm <code>` on the host")
        wait = await self._retry_after(txn.client_id, now)
        if wait is not None:  # locked: TOTP is never evaluated (no oracle)
            await self._failed(now, txn.client_id, "locked", remote_addr)
            return LoginResult("locked", retry_after_s=wait)
        step = self._totp.match(code, now, self._b.totp_window)  # TotpNotEnrolledError propagates
        if step is None:
            await self._register_failure(now, txn.client_id)
            await self._failed(now, txn.client_id, "invalid_code", remote_addr)
            return LoginResult("invalid_code")
        if not await self._store.claim_totp_step(step):
            await self._register_failure(now, txn.client_id)
            await self._failed(now, txn.client_id, "replayed_code", remote_addr)
            return LoginResult("invalid_code")
        await self._register_success(txn.client_id)
        if txn.consent == "denied":
            return self._denied(txn)
        if txn.consent == "pending":
            await self._store.update_txn(replace(txn, totp_ok=True))
            return LoginResult("wait_consent")
        return await self._mint(txn.txn_id, totp_ok_now=True)

    async def poll_login(self, txn_id: str, csrf: str) -> LoginResult:
        now = self._now()
        txn = await self._store.get_txn(txn_id, now)
        if txn is None:
            return LoginResult("expired")
        if not _eq(csrf, txn.csrf):
            await self._failed(now, txn.client_id, "bad_csrf", None)
            return LoginResult("bad_csrf")
        if txn.consent == "denied":
            return self._denied(txn)
        if txn.totp_ok and txn.consent in ("approved", "not_required"):
            return await self._mint(txn_id, totp_ok_now=False)
        return LoginResult("wait_consent")

    async def _mint(self, txn_id: str, *, totp_ok_now: bool) -> LoginResult:
        """Mint grant + code and delete the txn (serialised: one txn yields at most one code)."""
        async with self._lock:
            now = self._now()
            txn = await self._store.get_txn(txn_id, now)
            if txn is None:
                return LoginResult("expired")
            if txn.consent == "denied":
                return self._denied(txn)
            if txn.consent == "pending" or not (txn.totp_ok or totp_ok_now):
                return LoginResult("wait_consent")
            grant = Grant(grant_id=uuid.uuid4().hex, client_id=txn.client_id, subject=SUBJECT, scopes=txn.scopes,
                          resource=txn.resource, created_at=now, expires_at=now + timedelta(days=self._b.session_max_age_days))
            code = token_lifecycle.new_secret()
            await self._store.put_grant(grant)
            await self._store.put_code(AuthCode(
                code_hash=token_lifecycle.hash_secret(code), grant_id=grant.grant_id, client_id=txn.client_id,
                redirect_uri=txn.redirect_uri, redirect_uri_provided_explicitly=txn.redirect_uri_provided_explicitly,
                code_challenge=txn.code_challenge, scopes=txn.scopes, resource=txn.resource,
                expires_at=now + timedelta(seconds=self._b.auth_code_ttl_s)))
            await self._store.delete_txn(txn.txn_id)
        q = {"code": code, **({"state": txn.state} if txn.state is not None else {}), "iss": self.issuer()}
        p = urlsplit(txn.redirect_uri)
        query = f"{p.query}&{urlencode(q)}" if p.query else urlencode(q)
        url = urlunsplit((p.scheme, p.netloc, p.path, query, ""))
        await self._bus.publish(AuthorizationGranted(
            at=now, grant_id=grant.grant_id, client_id=grant.client_id, scopes=grant.scopes, resource=grant.resource,
            consent="cli" if txn.consent == "approved" else "not_required"))
        return LoginResult("redirect", redirect_url=url)

    # ---------------------------------------------------------------- consent
    async def _find_pending(self, code: str) -> AuthTxn:
        want = token_lifecycle.hash_secret(consent_dom.normalize(code))
        found: AuthTxn | None = None
        for t in await self._store.pending_consents(self._now()):  # no early exit
            if t.consent_code and _eq(token_lifecycle.hash_secret(consent_dom.normalize(t.consent_code)), want):
                found = t
        if found is None or not consent_dom.normalize(code):
            raise ConsentNotFoundError("unknown or expired consent code")
        return found

    async def deny_consent(self, code: str, *, actor: str) -> AuthTxn:
        async with self._lock:
            found = await self._find_pending(code)
            denied = replace(found, consent="denied", consent_code=None)  # code cleared atomically with the denial
            await self._store.update_txn(denied)
        await self._bus.publish(ConsentDenied(at=self._now(), client_id=found.client_id, actor=actor))
        log.info("consent denied by %s for client %s", actor, found.client_id)
        return denied

    def _denied(self, txn: AuthTxn) -> LoginResult:
        q = {"error": "access_denied", **({"state": txn.state} if txn.state is not None else {}), "iss": self.issuer()}
        p = urlsplit(txn.redirect_uri)
        query = f"{p.query}&{urlencode(q)}" if p.query else urlencode(q)
        return LoginResult("denied", redirect_url=urlunsplit((p.scheme, p.netloc, p.path, query, "")))

    async def approve_consent(self, code: str, *, actor: str) -> AuthTxn:
        found = await self._find_pending(code)
        approved = replace(found, consent="approved", consent_code=None)  # Amendment 5: plaintext code cleared atomically with approval
        await self._store.update_txn(approved)
        if self._b.consent_scope == "client":
            c = await self._store.get_client(found.client_id)
            if c is not None and not c.consented:
                await self._store.put_client(replace(c, consented=True))
        log.info("consent approved by %s for client %s", actor, found.client_id)
        return approved

    async def pending_consents(self) -> Sequence[AuthTxn]:
        return await self._store.pending_consents(self._now())

    # ---------------------------------------------------------------- token endpoint
    async def _take(self, code: str) -> tuple[str, AuthCode | None]:
        """Single-use consume. A replayed code revokes its grant."""
        h = token_lifecycle.hash_secret(code)
        now = self._now()
        take = await self._store.take_code(h, now)
        if take.reused and take.code is not None:
            await self._reuse(take.code.grant_id, take.code.client_id, "authorization_code", now)
            return h, None
        return h, take.code

    async def _reuse(self, grant_id: str, client_id: str, kind: str, now: datetime) -> None:
        revoked = await self._store.revoke_grant(grant_id, "reuse", now)
        await self._bus.publish(TokenReuseDetected(at=now, grant_id=grant_id, client_id=client_id, token_kind=kind))  # type: ignore[arg-type]
        if revoked:
            await self._bus.publish(SessionRevoked(at=now, grant_id=grant_id, client_id=client_id, count=1, reason="reuse", actor="system"))

    async def load_code(self, client_id: str, code: str) -> AuthCode | None:
        """Read-only peek (store.peek_code; multi-process safe). Only exchange_code consumes."""
        c = await self._store.peek_code(token_lifecycle.hash_secret(code), self._now())
        if c is None:
            await self._take(code)  # not live: a USED code replayed here revokes its grant (reuse); unknown/expired is a no-op
            return None
        return c if _eq(c.client_id, client_id) else None

    async def _issue(self, grant: Grant, now: datetime, scopes: Sequence[str]) -> tuple[IssuedTokens, TokenRecord, TokenRecord]:
        access, refresh = token_lifecycle.new_secret(), f"{grant.grant_id}.{token_lifecycle.new_secret()}"
        a_exp = min(now + timedelta(seconds=self._b.access_token_ttl_s), grant.expires_at)
        a = TokenRecord(token_lifecycle.hash_secret(access), "access", grant.grant_id, a_exp)
        r = TokenRecord(token_lifecycle.hash_secret(refresh), "refresh", grant.grant_id, grant.expires_at)
        return IssuedTokens(access, refresh, max(1, int((a_exp - now).total_seconds())), " ".join(scopes)), a, r

    async def exchange_code(self, client_id: str, code: str) -> IssuedTokens:
        now = self._now()
        _, ac = await self._take(code)
        if ac is None or not _eq(ac.client_id, client_id) or ac.expires_at <= now:
            raise _invalid_grant()
        grant = await self._store.get_grant(ac.grant_id)
        if grant is None or not token_lifecycle.grant_active(grant, now):
            raise _invalid_grant()
        issued, a, r = await self._issue(grant, now, grant.scopes)
        await self._store.put_token(a)
        await self._store.put_token(r)
        await self._bus.publish(TokenIssued(at=now, grant_id=grant.grant_id, client_id=grant.client_id, access_expires_at=a.expires_at))
        return issued

    async def refresh(self, client_id: str, refresh_token: str, scopes: Sequence[str]) -> IssuedTokens:
        now = self._now()
        grant_id = refresh_token.partition(".")[0]
        if not grant_id or "." not in refresh_token:
            raise _invalid_grant()
        grant = await self._store.get_grant(grant_id)
        if grant is None or not _eq(grant.client_id, client_id) or not set(scopes) <= set(grant.scopes):
            raise _invalid_grant()
        issued, a, r = await self._issue(grant, now, tuple(scopes) or grant.scopes)
        try:
            res = await self._store.rotate_refresh(token_lifecycle.hash_secret(refresh_token), a, r, now, self._b.refresh_reuse_grace_s)
        except ValueError:  # forged grant prefix on a valid secret
            raise _invalid_grant() from None
        if res.outcome == "ok":
            await self._bus.publish(TokenRefreshed(at=now, grant_id=grant.grant_id, client_id=grant.client_id, access_expires_at=a.expires_at))
            return issued
        if res.outcome == "reuse":  # store already revoked the grant + tokens
            await self._bus.publish(TokenReuseDetected(at=now, grant_id=grant.grant_id, client_id=grant.client_id, token_kind="refresh_token"))
            await self._bus.publish(SessionRevoked(at=now, grant_id=grant.grant_id, client_id=grant.client_id, count=1, reason="reuse", actor="system"))
        raise _invalid_grant()  # reuse_in_grace / expired / revoked / unknown: nothing revoked here

    async def revoke_token(self, token: str) -> None:
        """RFC 7009: revokes the whole grant of a valid access or refresh token; anything else is a no-op."""
        now = self._now()
        h = token_lifecycle.hash_secret(token)
        look = await self._store.lookup_access(h, now)
        grant = look.grant if look else None
        if grant is None and "." in token:
            g = await self._store.get_grant(token.partition(".")[0])
            if g is not None and token_lifecycle.grant_active(g, now):
                # prove possession of the refresh token without side effects on success: rotate, then revoke the grant
                _, a, r = await self._issue(g, now, g.scopes)
                try:
                    res = await self._store.rotate_refresh(h, a, r, now, self._b.refresh_reuse_grace_s)
                except ValueError:
                    return
                if res.outcome in ("ok", "reuse_in_grace"):
                    grant = g
        if grant is not None and await self._store.revoke_grant(grant.grant_id, "cli", now):
            await self._bus.publish(SessionRevoked(at=now, grant_id=grant.grant_id, client_id=grant.client_id, count=1, reason="cli", actor="client"))

    # ---------------------------------------------------------------- resource server
    async def verify_access(self, token: str) -> AccessClaims:
        now = self._now()
        look = await self._store.lookup_access(token_lifecycle.hash_secret(token), now)
        if look is None or not token_lifecycle.access_valid(look.token, look.grant, now, self.canonical_resource()):
            raise InvalidTokenError("invalid token")
        return AccessClaims(email=SUBJECT, subject=SUBJECT, audience=(look.grant.resource,), issuer=self.issuer(),
                            expires_at=look.token.expires_at)

    # ---------------------------------------------------------------- admin
    async def list_sessions(self) -> Sequence[SessionView]:
        clients = {c.client_id: c for c in await self._store.list_clients()}
        out = []
        for g in await self._store.list_grants(active_only=True, now=self._now()):
            c = clients.get(g.client_id)
            out.append(SessionView(g, c.client_name if c else g.client_id, c.kind if c else "dcr"))
        return sorted(out, key=lambda s: (s.grant.created_at, s.grant.grant_id))

    async def revoke(self, target: str, *, actor: str) -> int:
        now = self._now()
        if target == "all":
            n = await self.revoke_all("cli", actor=actor)
            if n == 0:
                raise SessionNotFoundError("no active sessions")
            return n
        grants = await self._store.list_grants(active_only=True, now=now)
        clients = await self._store.list_clients()
        cid: str | None = None
        gids = [g for g in grants if g.grant_id == target]
        if not gids:
            cids = [c.client_id for c in clients if c.client_id == target]
            if cids:
                cid = cids[0]
        if not gids and cid is None:
            gp = [g for g in grants if g.grant_id.startswith(target)]
            cp = [c.client_id for c in clients if c.client_id.startswith(target)]
            if len(gp) + len(cp) != 1 or not target:
                raise SessionNotFoundError("no unique session matches")
            gids, cid = gp, (cp[0] if cp else None)
        if cid is not None:  # H12: grants may be 0; always delete the registration (+ its txns/codes)
            n = await self._store.revoke_client(cid, "client_deleted", now)
            await self._store.delete_client(cid)
            await self._bus.publish(SessionRevoked(at=now, grant_id=None, client_id=cid, count=n, reason="client_deleted", actor=actor))
            return n
        g = gids[0]
        if not await self._store.revoke_grant(g.grant_id, "cli", now):
            raise SessionNotFoundError("session already revoked")
        await self._bus.publish(SessionRevoked(at=now, grant_id=g.grant_id, client_id=g.client_id, count=1, reason="cli", actor=actor))
        return 1

    async def list_clients(self, *, stale_only: bool = False) -> Sequence[ClientRow]:
        """H12: every registered client (grants incl. revoked/expired counted as "ever")."""
        now = self._now()
        grants = await self._store.list_grants(active_only=False, now=now)
        out = []
        for c in await self._store.list_clients():
            mine = [g for g in grants if g.client_id == c.client_id]
            stale = not mine and (now - c.registered_at).total_seconds() > STALE_CLIENT_S
            if stale_only and not stale:
                continue
            out.append(ClientRow(c.client_id, c.client_name, c.kind, c.registered_at,
                                 max((g.created_at for g in mine), default=None), len(mine), stale))
        return out

    async def revoke_stale_clients(self, *, actor: str) -> int:
        """H12: `csb revoke client --stale --yes`: delete every stale client; returns how many."""
        rows = await self.list_clients(stale_only=True)
        for r in rows:
            await self.revoke(r.client_id, actor=actor)
        return len(rows)

    async def revoke_all(self, reason: RevokeReason, *, actor: str) -> int:
        now = self._now()
        n = await self._store.revoke_all(reason, now)
        if n:
            await self._bus.publish(SessionRevoked(at=now, grant_id=None, client_id=None, count=n, reason=reason, actor=actor))
        return n

    async def totp_enrol(self, *, reset: bool, actor: str) -> TotpEnrolment:
        if not reset and self._totp.confirmed():  # TotpFileVerifier needs the unlocked vault (BridgeLockedError otherwise)
            raise ConfigError("TOTP already enrolled; use reset")
        enrolment = self._totp.enrol(label=self._b.totp_label, account=self._cfg.tunnel.hostname)
        if reset:
            await self.revoke_all("totp_reset", actor=actor)
            await self._store.clear_lockouts()
        return enrolment

    async def totp_confirm(self, code: str) -> bool:
        step = self._totp.match(code, self._now(), self._b.totp_window)
        if step is None or not await self._store.claim_totp_step(step):
            return False
        self._totp.mark_confirmed()
        return True

    async def unlock(self) -> None:
        await self._store.clear_lockouts()

    async def gc(self) -> int:
        now = self._now()
        return await self._store.delete_expired_txns(now) + await self._store.gc(now, self._b.client_idle_gc_days)
