# OA-WP4 contract requests / notes (no frozen-file edit required)

1. Coded against `ports.OAuthService` @1c7400c (oa/WP3 not yet published at time of writing). Needs from WP3: `OAuthServiceImpl(cfg, store, totp, fetcher, bus, clock)`; `ClientRegistrationError` message containing "redirect" for redirect-URI rejections (maps to RFC 7591 `invalid_redirect_uri`, else `invalid_client_metadata`).
2. `exchange_code`/`refresh` MUST raise a `CsbError` other than `OAuthStoreError` (e.g. `InvalidTokenError`) for every invalid_grant case (unknown/used/expired/revoked/reuse/reuse_in_grace); `OAuthStoreError` is propagated (HTTP 500, fail closed).
3. No read-only refresh peek in `OAuthService`: `CsbAuthProvider.load_refresh_token` returns a stub bound to the presented client_id; validation happens atomically in `refresh()` (which must check the token belongs to `client_id`, else invalid_grant).
4. `revoke_token(token)` must accept access OR refresh plaintext (adapter passes whatever the client sent; `/revoke` cannot tell them apart, `load_access_token` returns None).
5. `begin_authorization` must raise `ClientRegistrationError` for a resource != canonical (adapter maps to `invalid_request`; SDK redirects with error only for validated redirect URIs).
6. `submit_login`/`poll_login` may raise `LoginLockedError(retry_after_s=...)` (handled → 429), `TotpNotEnrolledError` (→ 503 page).
7. Metadata documents are hand-built dicts (not pydantic `OAuthMetadata`) because `AnyHttpUrl` appends a trailing slash to `issuer` (RFC 8414 exact-match break). PRM likewise.
8. `OAuthService.load_code(client_id, code)` returns `AuthCode`; `AuthCode.redirect_uri` must be the exact string registered.
