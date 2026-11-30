# OA-WP3 contract requests (no frozen file edited)
1. `OAuthStore` has no read-only code peek. `load_code` consumes via `take_code` and caches the AuthCode in-process until `exchange_code`/ttl (works single-process only). Request: `peek_code(code_hash, now) -> AuthCode | None`.
2. `OAuthStore` cannot look up a refresh token (grant unknown before `rotate_refresh`, which requires successor tokens with the grant_id). Workaround: refresh tokens are `"<grant_id>.<secret>"`; hash covers the whole string. Request: rotate_refresh variant that derives the grant itself.
3. `AuthTxn.consent_code` must hold the plaintext (login page shows it), contradicting the "stored only hashed" note; compare is hash-based/constant-time. Request: persist hash + return plaintext only from begin_authorization, if the page can get it another way.
4. `OAuthService` Protocol lacks `gc()`; impl has `OAuthServiceImpl.gc()` (Serve takes `oauth_gc` callable).
5. WP4 request (6) LoginLockedError from submit_login/poll_login: NOT done; STUDY/ports specify `LoginResult(status="locked", retry_after_s)` (never raises for user errors). WP4 must map it to 429.
6. Honoured WP4 (1)-(5): invalid grants raise AccessDeniedError("invalid_grant"); refresh checks client; revoke_token handles access+refresh; redirect errors contain "redirect"; resource mismatch -> ClientRegistrationError.
7. tests/unit/application/test_subscribers.py::test_samples_cover_all_events (not owned) needs the 9 OAuth samples; covered in test_oauth_hooks.py instead.
