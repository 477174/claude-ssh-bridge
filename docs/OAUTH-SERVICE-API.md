# OAuthServiceImpl — public API (WP3)

`csb.application.oauth_service.OAuthServiceImpl(cfg: Config, store: OAuthStore, totp: TotpVerifier, fetcher: ClientMetadataFetcher | None, bus: EventBus, clock: Clock)`
implements `ports.OAuthService` (all methods in ports.py) plus `async gc() -> int` (store.gc; Serve calls it hourly).

## Error mapping (WP4 maps to OAuth errors)
| Raised | Meaning |
|---|---|
| `ClientRegistrationError` | DCR/CIMD/authorize refused: DCR disabled, redirect not allowlisted / not registered for client, cap, rate, bad PKCE challenge, bad scope, resource != canonical, `max_active_grants` reached |
| `AccessDeniedError("invalid_grant")` | exchange_code / refresh failure of any kind (unknown, expired, reused, grace, wrong client, revoked) -> HTTP 400 `invalid_grant` |
| `InvalidTokenError` | verify_access failure -> 401 |
| `ConsentNotFoundError` / `SessionNotFoundError` / `TotpNotEnrolledError` / `OAuthStoreError` | see ports |
| `ConfigError` | `totp_enrol(reset=False)` while already confirmed |

## Semantics WP4 must know
* `LoginResult.status`: `redirect` (redirect_url = `redirect_uri?code=..&state=..&iss=<issuer>`), `wait_consent`, `invalid_code`, `locked` (+retry_after_s), `expired` (txn gone), `bad_csrf`. `submit_login` never raises for user errors; it raises `TotpNotEnrolledError` when no secret is enrolled.
* `AuthTxn.consent_code` (plaintext, shown on the login page) is non-None iff consent == "pending"/"approved".
* `load_code` = peek-with-cache (the store has no read-only peek): it consumes via `take_code` once and keeps the AuthCode in a process-local cache until `exchange_code` (or ttl). Repeated `load_code` before exchange returns the cached code; a code replayed after exchange => grant revoked + TokenReuseDetected, returns None. Returns None when `client_id` differs.
* `exchange_code(client_id, code)` raises `AccessDeniedError("invalid_grant")` on every failure. PKCE/redirect_uri checking is the SDK's job (`load_code` -> compare -> `exchange_code`); the service ALSO exposes `AuthCode` fields for that.
* Refresh tokens are `"<grant_id>.<secret>"` (opaque to clients). Access tokens are plain `token_urlsafe(32)`.
* `revoke_token(token)` revokes the whole grant of a valid access/refresh token; unknown => no-op.
* `revoke(target, actor=)`: `"all"` | client_id | grant_id | unique prefix (grant or client); none/ambiguous => `SessionNotFoundError`.
* `approve_consent(code, actor=)` is case/dash-insensitive; marks the txn `approved` (and the client `consented` when `consent_scope="client"`). The redirect code is minted by `submit_login` (if TOTP comes after approval) or `poll_login` (TOTP already ok).
* `ConsentRequested` is published by `begin_authorization` after the pending txn is stored.
* verify_access returns `AccessClaims(email="owner", subject="owner", audience=(grant.resource,), issuer=issuer(), expires_at=token.expires_at)`.
* Events published only after the store write.
