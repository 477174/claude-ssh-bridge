# SM-C requests (oauth WP)
1. `composition.py` (B): `TotpFileVerifier(path, owner=...)` no longer takes `vault=`; drop vault wiring and `BridgeLockedError`/`NO_VAULT_MSG` handling around TOTP/oauth. `oauth_login.WAIT_PATH` and `build_login_routes` wait route removed. Control ops `consent`, `consent_deny`, `consents` must be removed from `oauth_ops` (no service methods exist).
2. `OAuthServiceImpl.revoke_all(reason)`: returns count; publishes `SessionRevoked` only for reasons in its Literal (cli/reuse/panic/off/totp_reset/expired/client_deleted). For `idle`/`migration` it publishes nothing. Callers (BridgeState/Panic/Idle/MigrateLegacy) MUST publish `GrantsRevoked(reason, count)` themselves (off/idle/panic/migration). `SessionRevoked` (frozen) lacks `idle`/`migration`; no change requested.
3. `tests/unit/application/{test_oauth_world,test_oauth_service,test_oauth_lockout}.py` were adapted by C (consent removed; B-owned dir, conflict only if B touched them). `test_oauth_hooks.py` (notifier/ConsentRequested) NOT touched: B/G must delete the consent cases. `tests/unit/application/test_subscribers.py` same.
4. `domain/consent.py` unused by C now (G deletes); its test `tests/unit/domain/test_oauth_consent.py` removed by C.
5. `cli/cmd_sessions.py`: `csb consent` removed; `csb sessions` no longer shows pending consents. `tests/regression/test_h14_totp_vault.py` is G's (delete).
6. Sqlite store: SCHEMA_VERSION 2; v1 pending txns are discarded, `clients.data.consented` stripped, other tables untouched.

**Status: resolved at integration (see CONTRACT-AMENDMENT-13 addendum).**
