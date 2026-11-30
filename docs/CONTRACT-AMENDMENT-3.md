# Contract Amendment 3 — builtin OAuth authorization server

Source: `docs/STUDY-OAUTH.md`. Frozen files changed: `ports.py`, `events.py`, `errors.py`, `config/schema.py`. Contracts only (Protocols, dataclasses, pydantic models, error types); no logic. Hashes re-recorded in `tests/architecture/frozen_hashes.json`.

| # | Decision | Where |
|---|---|---|
| a | `AuthCfg.provider` gains `"builtin"`; `allowed_emails` defaults `()`, `audience` defaults `""`; model validator requires both (>=1 email) for every other provider. Schema default provider unchanged (`cloudflare_access`); `csb init` writes `builtin` | schema.py |
| b | New `AuthCfg.builtin: BuiltinAuthCfg` (+ `LockoutCfg`): full field table in STUDY-OAUTH §7 | schema.py |
| c | New constants `CLAUDE_CLIENT_METADATA_URL, OAUTH_SCOPE, OAUTH_{AUTHORIZE,TOKEN,REGISTER,REVOKE,LOGIN}_PATH, OAUTH_AS_METADATA_PATH, OAUTH_PRM_PATH, TOTP_DIGITS, TOTP_PERIOD_S` | schema.py |
| d | Ports `OAuthStore`, `TotpVerifier`, `ClientMetadataFetcher`, `OAuthService` + value types (`OAuthClient, AuthTxn, AuthCode, CodeTake, Grant, TokenRecord, RotateResult, AccessLookup, LockoutState, SessionView, TotpEnrolment, ClientMetadataDoc, ClientRegistrationRequest, LoginResult, IssuedTokens`). `AccessVerifier` unchanged: the `builtin` adapter implements it via `OAuthService.verify_access` | ports.py |
| e | 8 events: `OAuthClientRegistered, AuthorizationGranted, TokenIssued, TokenRefreshed, TokenReuseDetected, LoginFailed, LoginLockedOut, SessionRevoked` appended to `ALL_EVENTS` (24). No event carries a secret/token/code. `tests/architecture/test_events.py` count 16→24; producer/consumer guard is **red until WP3 merges** (expected) | events.py, tests |
| f | Errors: `ClientRegistrationError` (`client_registration_rejected`, 16), `LoginLockedError` (`login_locked`, 17), `ConsentNotFoundError` (`consent_not_found`, 18), `SessionNotFoundError` (`session_not_found`, 19), `TotpNotEnrolledError` (`totp_not_enrolled`, 2), `OAuthStoreError` (`oauth_store_error`, 51) | errors.py |
| g | All OAuth clients are public (auth method `none`); no secret fields in contracts | ports.py |
| h | Atomic compound store ops (`take_code`, `rotate_refresh`, `claim_totp_step`, `record_registration`) are part of the port, not composed by callers | ports.py |
| i | Dependency: `segno>=1.6` (QR). TOTP = stdlib. `uv.lock` updated | pyproject.toml, uv.lock |
| j | Frozen hashes re-recorded | tests/architecture/frozen_hashes.json |
