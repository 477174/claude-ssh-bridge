# OAuth runtime seam (WP5 -> WP6)

All CLI access goes through `Runtime` (cli/runtime.py). WP6 never imports adapters.

## Runtime additions (fields with defaults; FakeRuntime sets/overrides them)
| Member | Signature |
|---|---|
| `oauth_service` | `(app) -> OAuthService` direct in-process service (store+totp); raises `ConfigError` unless `auth.provider=="builtin"`. For local use only (server down) |
| `oauth_doctor` | `(app) -> doctor.OAuthProbe \| None` (None unless builtin); pass as `DoctorEnv(oauth=...)` |
| `service_owner` | `(cfg) -> tuple[int,int] \| None` (uid, gid) of `server.service_user`, None if user missing |

`DoctorEnv.oauth: OAuthProbe | None = None` (new, defaulted). For builtin the doctor skips `auth.jwks`/`auth.jwt_selftest`.

## Control ops (`rt.run_op(app, op, args)`; server-side, peer-uid policy of the socket; JSON-safe)
| op | args | returns | server down |
|---|---|---|---|
| `consent` | `{code}` | `{"client_id"}` ; `ConsentNotFoundError` (exit 18) | `CsbError` "server not running" |
| `consent_deny` | `{code}` | `{"client_id"}`; `ConsentNotFoundError`; drops the pending txn (login page shows expired) | `CsbError` server not running |
| `consents` | `{}` | `[{client_id, client_name, redirect_host, created_at, expires_at, code}]` | local |
| `sessions` | `{}` | `[{grant_id, client_id, client_name, client_kind, created_at, expires_at, last_used_at, revoked_at}]` (ISO or null) | local |
| `revoke` | `{target}` (`all`\|client_id\|grant_id\|prefix) | `{"revoked": n}`; `SessionNotFoundError` (exit 19) | local |
| `unlock` | `{}` | `{"unlocked": true}` | local |
| `totp_enroll` | `{reset?: bool=false}` | `{secret_b32, otpauth_uri}` (ONCE); `ConfigError` if confirmed and not reset | local iff euid==0 (secret chowned to service user) or invoker is the service user |
| `totp_reset` | `{}` | same as `totp_enroll` with reset=true (revokes all sessions, clears lockouts) | same |
| `totp_confirm` | `{code}` | `{"confirmed": bool}` | same |
| `totp_show_uri` | `{}` | `{secret_b32, otpauth_uri}` only while unconfirmed (else `ConfigError`, exit 2) | same |
| (non-builtin) | any of the above | `ConfigError("auth.provider is not builtin")` | |

Local fallback otherwise raises `CsbError("server not running; start `csb serve`")` (or `ConfigError` explaining euid for totp ops).
