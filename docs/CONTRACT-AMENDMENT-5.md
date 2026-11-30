# Contract Amendment 5 (builtin OAuth, post wave B)

| # | Change | File |
|---|---|---|
| a | `OAuthStore.peek_code(code_hash, now) -> AuthCode | None` (read-only, never consumes; None if unknown/used/expired). Implemented in SqliteOAuthStore + FakeOAuthStore + contract case. `OAuthServiceImpl.load_code` uses it (in-process consumed-code cache removed; multi-process safe). `exchange_code` still uses `take_code`. | ports.py, adapters/oauth_store_sqlite.py, tests/fakes/oauth_store.py, tests/contract/suites/oauth_store.py |
| b | Refresh token `"<grant_id>.<secret>"` accepted as design; only `<secret>` is hashed; grant_id prefix is not secret. No port change. | docs |
| c | Plaintext `AuthTxn.consent_code` accepted only as a short-lived display code: TTL = txn TTL; set None atomically on approval (and gone with expired txn / gc); never logged/audited/notified. Regression test added. | ports.py (comment), oauth_service.py, tests |
| d | `OAuthService.gc() -> int` added to the Protocol. | ports.py |
| e | Locked login keeps `LoginResult(status="locked", retry_after_s)`; oauth_login maps it to 429 + Retry-After; `LoginLockedError` handling removed from the adapter. | adapters/oauth_login.py |
| f | test_subscribers SAMPLES cover the 9 OAuth events. | tests |
| g | Guard: subscribers.wire subscribed TokenIssued/TokenRefreshed/LoginFailed via a loop var (invisible to the AST scan); now explicit `bus.subscribe(X, bus.on_audit)` lines. All 25 events have producer + consumer. | application/subscribers.py |
| h | Frozen hashes re-recorded. | frozen_hashes.json |
