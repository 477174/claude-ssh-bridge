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
- Consent code: `domain.consent.new_code()` -> `XXXX-XXXX` (alphabet without 0/O/1/I/L). Stored/looked up only as sha256 of `consent.normalize(code)` (upper, no dashes/whitespace); `approve_consent` is case-insensitive and ignores `-`. Plaintext only on the login page; never in events/audit/notifications.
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
