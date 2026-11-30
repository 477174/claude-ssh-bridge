# Contract Amendment 4 (builtin OAuth, post wave A)

| # | Change | File |
|---|---|---|
| a | New event `ConsentRequested(consent_request_id, client_name, created_at, expires_at)` (no consent code plaintext). Audited + notifier subscriber; producer/subscribers wired by WP3. `ALL_EVENTS` = 25 | events.py, tests/architecture/test_events.py |
| b | `auth.builtin.refresh_reuse_grace_s` default 0 -> 10 | config/schema.py |
| c | `TotpVerifier.enrol(label, account)` persists label/account in the secret file; `show_enrolment()` rebuilds the otpauth URI from them (no params). Fake, TotpFileVerifier, contract test aligned | ports.py, tests/fakes/oauth_small.py, tests/contract/test_totp_verifier.py |
| d | Guard `tests/architecture/test_oauth_mirrors.py`: domain `totp.DIGITS/PERIOD_S` and `token_lifecycle.RotateOutcome` == schema/ports | tests |
| e | `oauth_store_sqlite` imports `domain.token_lifecycle.refresh_decision` (fallback removed). Order: grant revoked/token revoked -> **expired (grant or token) -> reuse/reuse_in_grace** -> ok. A used refresh token past its own/grant expiry reports `expired`, not `reuse` (no family revoke). | adapters/oauth_store_sqlite.py |
| f | Frozen hashes re-recorded | frozen_hashes.json |

Note: `test_every_event_has_producer_and_consumer` fails for `ConsentRequested` (and the other OAuth events) until WP3 wires publish/subscribe.
