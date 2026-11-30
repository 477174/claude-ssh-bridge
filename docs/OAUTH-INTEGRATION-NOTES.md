# OAuth integration notes (WP3–WP7)

## Adapters / fakes (real signatures)
- `TotpFileVerifier(path: Path, *, owner: tuple[int,int] | None = None)` — file 0600 atomic JSON `{secret_b32, confirmed, label, account}`; `owner` chown only if euid 0. Sync. `enrol(*, label, account)`; `show_enrolment()` (no args; only unconfirmed, else ConfigError); `match(code, at, window) -> step|None` (6 ASCII digits only); TotpNotEnrolledError if no file.
- `HttpClientMetadataFetcher(client: httpx.AsyncClient, allowed: Collection[str], redirect_ok: Callable[[str], bool])` — the request is made with `follow_redirects=False` (client's own setting ignored); url must be in `allowed` and https. `redirect_ok` validates redirect_uris in the fetched doc: wire `domain.redirects` check (e.g. `lambda u: redirects.<validator>(u)` with the CLAUDE_REDIRECT_URI + loopback rules). 5 s, <=5 KB, application/json, doc client_id == url. Failures => `ClientRegistrationError`.
- `SqliteOAuthStore(path: Path)` — stdlib sqlite3 run in a thread, schema v1, lazy init. Ops atomic inside one transaction (`take_code`, `rotate_refresh`, `claim_totp_step`, `record_registration`).
- Fakes (tests/fakes): `FakeOAuthStore` (oauth_store.py), `FakeTotpVerifier(); .code_at(at)`, `FakeClientMetadataFetcher(docs: Mapping[str, ClientMetadataDoc] | None)` (oauth_small.py). Contract suites in tests/contract/suites/oauth_store.py run on both store impls.

## Semantics
- Refresh decision (`domain.token_lifecycle.refresh_decision`, used by both stores): unknown (missing / not refresh kind) -> revoked (grant or token) -> expired (grant or token) -> used: `reuse_in_grace` if `now - used_at <= grace_s` (inclusive) else `reuse` -> ok.
- `reuse` => store revokes whole grant (reason "reuse"); caller publishes `TokenReuseDetected` + `SessionRevoked`, returns `invalid_grant`.
- `reuse_in_grace` => caller returns 400 `invalid_grant`; NOTHING revoked, no tokens issued, successor stays valid. Default `refresh_reuse_grace_s` = 10.
- `take_code(code_hash, now) -> CodeTake(code, reused)`: single-use atomic. First call: `code` set, `reused=False`. Replay: `reused=True` and `code` still returned (to learn grant_id for revocation => revoke grant, `TokenReuseDetected`, invalid_grant). Replay is reported even past ttl. Unknown, or fresh but expired: `code=None, reused=False`.
- Consent code (Amendment 5): `domain.consent.new_code()` -> `XXXX-XXXX` (alphabet without 0/O/1/I/L). Stored PLAINTEXT in `AuthTxn.consent_code` ONLY because it is a short-lived display code: TTL = authorization txn TTL (`login_ttl_s`); set to `None` in the same `update_txn` that sets `consent="approved"` (expired txns are invisible to `get_txn`/`pending_consents` and removed by `gc`); never logged, audited or notified (`ConsentRequested` has no code). Lookup compares sha256 of `consent.normalize(code)`; `approve_consent` is case-insensitive and ignores `-`. Shown only on the login page while `consent == "pending"`.
- Refresh token format (Amendment 5): `"<grant_id>.<secret>"`. Only the `<secret>` part is hashed/stored; the `grant_id` prefix is not secret (used to locate the grant).
- `load_code` = `OAuthStore.peek_code(code_hash, now)` (read-only: None if unknown/used/expired; no in-process cache, multi-process safe). Only `exchange_code` calls `take_code`.
- `LoginResult(status="locked", retry_after_s)` => oauth_login maps to HTTP 429 + `Retry-After`; `LoginLockedError` is not used by the login adapter.
- Tokens/codes cross ports only as sha256 hex (`domain.token_lifecycle.hash_secret`).

## Events (all in `events.py`; none carries secrets)
| Event | Producer | Consumers |
|---|---|---|
| OAuthClientRegistered | register_client (WP3) | audit |
| AuthorizationGranted | login/approve_consent (WP3) | audit |
| TokenIssued / TokenRefreshed | exchange_code / refresh (WP3) | audit |
| TokenReuseDetected | exchange_code / refresh on `reuse` (WP3) | audit, notifier |
| LoginFailed / LoginLockedOut | login (WP3) | audit (+notifier for lockout) |
| SessionRevoked | revoke/panic/off/totp reset (WP3/WP6) | audit |
| ConsentRequested | begin_authorization when consent pending (WP3) | audit, notifier (message: client name, expiry, "csb consent <code>" hint WITHOUT code) |

Wire all in `application/subscribers.py::wire`; `test_events` requires a producer and a consumer for each.

## WP5/WP6/WP7 wiring
Constructors (exact):
- `OAuthServiceImpl(cfg, store, totp, fetcher, bus, clock)` (application/oauth_service.py; `fetcher` may be None)
- `SqliteOAuthStore(path: Path)` (path = state dir `oauth.db`, parent created, file 0600)
- `TotpFileVerifier(path: Path, *, owner: tuple[int, int] | None = None)`
- `HttpClientMetadataFetcher(client: httpx.AsyncClient, allowed: Collection[str], redirect_ok: Callable[[str], bool])`
- `BuiltinAccessVerifier(service)`; extractor `builtin_extractor(headers)`
- `build_oauth_routes(service, cfg) -> list[Route]` (OAuth + login routes); `oauth_public_paths(service, cfg) -> frozenset[str]`; `resource_metadata_url(service) -> str`
- `mcp_server.build_app(facade, *, server, auth, verifier, extract, public_hostname, clock, publish=None, oauth_routes=None, public_paths=None, resource_metadata_url=None)`. Builtin: pass `BuiltinAccessVerifier`, `builtin_extractor`, `build_oauth_routes(...)`, `oauth_public_paths(...)`, `resource_metadata_url(...)`.

Composition (WP5, composition.py, only when `auth.mode == builtin`):
- Build one store/totp/fetcher/service; pass `oauth=service` to `Panic(...)` (revokes "panic") and `BridgeState(..., oauth=service, revoke_grants_on_off=cfg.auth.builtin.<revoke-on-off option>)` (revokes "off").
- `Serve(..., oauth_gc=service.gc)` (periodic gc loop; `gc` is on the OAuthService Protocol).
- `subscribers.wire` already subscribes the 9 OAuth events (audit; notifier for client/grant/lockout/reuse/revoked/consent).
- Control-socket ops (server process, so the service user owns files): `consent` (approve_consent(code, actor)), `sessions` (list_sessions), `revoke` (revoke(target, actor)), `totp_enroll` (server-side `totp_enrol(reset, actor)` + `totp_confirm`; file created by the service user). Root-CLI fallback when the server is down: enrol directly with `TotpFileVerifier(path, owner=(uid, gid))` of the service user (chown honoured only when euid 0; decision 4). Store ops from the CLI directly are safe (sqlite multi-process; `peek_code`/`take_code` atomic).

Doctor (WP5): builtin checks: totp secret exists/confirmed/0600/owned by service user; oauth.db 0600 + schema version; issuer/canonical resource https + hostname; `auth.builtin` allowlists non-empty; tunnel path routes `/.well-known/*`, `/authorize`, `/token`, `/register`, `/login*` publicly (no Access policy blocking them).

CLI (WP6): `csb auth totp enroll [--reset]` / `confirm` / `unlock`, `csb consent <code>`, `csb sessions [--json]`, `csb revoke <all|client_id|grant_id|prefix>`; `csb init` builtin default. `--json` envelope, exit codes per errors.py (ConsentNotFoundError, SessionNotFoundError, TotpNotEnrolledError).

Docker e2e (WP7): config.builtin.toml; flow DCR -> /authorize -> login page (TOTP from enrolled secret) -> `csb consent` -> code -> /token (PKCE) -> /mcp with bearer -> refresh rotation + reuse => grant revoked; unauth /mcp => 401 + `WWW-Authenticate` resource_metadata; lockout => 429 + Retry-After; panic => tokens rejected.
