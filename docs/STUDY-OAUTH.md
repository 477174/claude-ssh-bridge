# STUDY-OAUTH — built-in OAuth authorization server with TOTP (`auth.provider = "builtin"`)

Status: design frozen with Contract Amendment 3 (`docs/CONTRACT-AMENDMENT-3.md`). Extends `docs/STUDY.md` (threats T1–T15, controls S1–S18). Nothing here was executed; code is written by the work packages in §14.

## 1. Goal & verified facts

User needs **no** IdP / Cloudflare Access / API token. Only the existing tunnel carries traffic. csb is itself OAuth 2.1 AS + RS; the single resource owner proves identity with a TOTP code on a csb-served page. `cloudflare_access` and `oidc_jwt` stay supported; `csb init` now writes `builtin`.

| # | Fact | Source (fetched with curl this session) |
|---|------|--------|
| V1 | Latest MCP spec revision is **2026-07-28**. MCP server = OAuth 2.1 resource server; the AS may be hosted with the RS. | https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization |
| V2 | 401 MUST carry `WWW-Authenticate: Bearer resource_metadata="<PRM url>"` (+ SHOULD `scope`); PRM at `/.well-known/oauth-protected-resource[/<path>]` (RFC 9728 §3.1, §5.1); clients then read AS metadata (RFC 8414). | same, "Authorization Server Discovery" |
| V3 | Registration priority: **Client ID Metadata Documents (CIMD, draft-ietf-oauth-client-id-metadata-document-00) — AS SHOULD support**; pre-registration; DCR (RFC 7591) MAY. AS advertises CIMD with `client_id_metadata_document_supported: true`. client_id = https URL with a path; the document must contain `client_id` (== URL), `client_name`, `redirect_uris`. | `.../basic/authorization/client-registration` |
| V4 | Clients MUST send `resource` (RFC 8707); servers MUST validate that tokens were issued for them as audience and MUST NOT accept/transit other tokens. Canonical URI, no fragment, no trailing slash preferred. | "Resource Parameter Implementation", "Token Handling" |
| V5 | PKCE required; clients MUST use S256 and verify the AS advertises `code_challenge_methods_supported`. | same |
| V6 | Bearer token in the `Authorization` header on **every** HTTP request, never in the query string. | "Token Requirements" |
| V7 | AS SHOULD return RFC 9207 `iss` in authorization responses and advertise `authorization_response_iss_parameter_supported: true`. Refresh tokens: AS retains discretion; no `offline_access` in PRM/WWW-Authenticate. | "Authorization Response Validation", "Refresh Tokens" |
| V8 | **Claude custom connector**: callback `https://claude.ai/api/mcp/auth_callback`; OAuth-client choices in the UI: *"Use Claude's published identity (Recommended)"* (= CIMD), *"Register automatically"* (= DCR), *"Use your own OAuth client"*; server must be reachable on **HTTPS port 443**; connections originate from **Anthropic's servers** (also for Desktop/Cowork). | Claude Help Center article 11175166 (get started with custom connectors using remote MCP) |
| V9 | Claude's published identity: `GET https://claude.ai/oauth/mcp-oauth-client-metadata` → `{"client_id":"https://claude.ai/oauth/mcp-oauth-client-metadata","client_name":"Claude","redirect_uris":["https://claude.ai/api/mcp/auth_callback"],"grant_types":["authorization_code","refresh_token","urn:ietf:params:oauth:grant-type:jwt-bearer"],"response_types":["code"],"token_endpoint_auth_method":"none"}` — **one client_id shared by every Claude user** (drives consent design, D9). | curl |
| V10 | Installed `mcp 1.25.0`: `mcp.server.auth.{provider,routes,settings,handlers.*,middleware.*}` ship AS handlers (`/authorize`, `/token`, `/register`, `/revoke`, metadata), PRM routes, `ClientAuthenticator`, bearer middleware, `OAuthMetadata.client_id_metadata_document_supported`; `mcp.client.auth.OAuthClientProvider` implements the client side (PRM → AS metadata → DCR/CIMD → PKCE → refresh). | `.venv/lib/python3.12/site-packages/mcp/` |
| V11 | RFC 6238 TOTP: HMAC-SHA1, 30 s, 6 digits, ±1 step window (RFC 4226 truncation). | RFCs |

## 2. Decisions

| ID | Decision | Why / rejected alternative |
|---|---|---|
| D1 | **Reuse SDK handlers** for `/authorize`, `/token`, `/register`, `/revoke`, PRM routes; **write** metadata route, `/login`, provider adapter, verifier (§3). | SDK already validates params, exact redirect_uri, S256, errors, CORS, body limits. Rejected `create_auth_routes()` as-is: hardcodes `token_endpoint_auth_methods_supported=[client_secret_*]`, can't add `iss`; `ClientAuthenticator` compares plaintext secrets. |
| D2 | **All clients are public** (`token_endpoint_auth_method="none"`, PKCE mandatory). A DCR request asking for a secret is registered as `none`: the provider mutates `client_info` (SDK serialises that same object after `register_client`; RFC 7591 §3.2.1 allows server-replaced metadata). | Claude uses `none`; PKCE binds the code; no client secret to store. |
| D3 | **Support both CIMD and DCR.** CIMD only for `allowed_client_metadata_urls` (default exactly Claude's URL) ⇒ no SSRF. DCR on by default, capped. | V3/V8; user asked for DCR. |
| D4 | **Opaque tokens** (`secrets.token_urlsafe(32)`), sha256 at rest, server-side lookup on every request. Not JWT. | Instant revocation, fail-closed, no signing key. Cost: one sqlite read/request. |
| D5 | **sqlite (stdlib)** `oauth.db`, 0600, WAL, `busy_timeout`, `BEGIN IMMEDIATE` for ATOMIC ops. Not JSON. | Server **and** CLI processes write; single-use code, refresh rotation and TOTP-step CAS need real transactions. |
| D6 | **TOTP = stdlib `hmac`/`hashlib`/`base64` (~25 LOC in `domain/totp.py`), no `pyotp`.** QR = **`segno`** (zero-dependency; `.terminal()`), plus `otpauth://` URI and base32. | "no dependency for a few lines"; RFC vectors in one unit test. `segno` over `qrcode` (Pillow ecosystem). Declared in pyproject, locked. |
| D7 | Secret file `totp_secret_file`: JSON `{v,secret_b32,confirmed}`, 0600, atomic write (tmp + `os.replace`), perms verified on read (`InsecurePermissionsError`). Replay state lives in sqlite. | Service-user ownership: generated **inside the server process** (control op) when it runs (§10.1). |
| D8 | Replay = **monotonic step claim**: accept only if matched step `> last_claimed_step` (CAS in store). | Simple, persistent, race-free (±1 window can't re-use t-1 after t). |
| D9 | Consent: TOTP on the page **plus `csb consent <code>` on the host for every new grant** when `require_cli_consent_for_new_client=true` (default, `consent_scope="grant"`); `"client"` = only first grant of a client_id. Refresh never needs TOTP/consent until max session age. | V9: the CIMD client_id is shared by all Claude users, so "new client" alone never fires for an attacker who adds the owner's URL to *their own* Claude account and phishes a TOTP. 30-day cadence keeps it usable. |
| D10 | **Audience binding**: resource = `https://<tunnel.hostname><server.path>`; `resource` absent ⇒ canonical; present ≠ canonical ⇒ reject. Code/grant/token carry `resource`; `verify_access` re-checks. | V4. |
| D11 | Issuer `https://<tunnel.hostname>` derived, never configured; AS endpoints at root paths on the same loopback server; Host check retained. | SSOT; Claude needs 443/https (V8). |
| D12 | Include `iss` in the success redirect; advertise `authorization_response_iss_parameter_supported=true` (V7). | Mix-up defence. SDK error redirects lack `iss` (Q1). |
| D13 | One scope `csb`; missing scope ⇒ `csb`. | Single owner. |
| D14 | Refresh rotates on every use; reuse ⇒ whole grant revoked + `TokenReuseDetected`. `refresh_reuse_grace_s` default 0. Grant lifetime absolute `session_max_age_days`; refresh expiry = grant expiry. | OAuth 2.1 §4.3.1 / RFC 9700. Grace for possible Anthropic retries (Q2). |
| D15 | `csb off` keeps grants unless `revoke_grants_on_off`; **`panic` always `revoke_all("panic")`**; `totp reset` revokes all. | S17. |
| D16 | No `ConsentChannel` port: consent is a field of `AuthTxn` set via `OAuthService.approve_consent` (control op). | Fewer parts. |
| D17 | `show-uri` only while enrolment is **unconfirmed**; `enroll` ends by asking for the first code (`mark_confirmed`). Afterwards: reset only. | "Shown once", yet recoverable if the scan failed. |
| D18 | Login page = stdlib string templates + `html.escape`; no Jinja, no JS; `<meta http-equiv=refresh>` for the wait page. | No deps. |

## 3. SDK reuse matrix

| Piece | Reused from `mcp.server.auth` | Written in csb |
|---|---|---|
| `/authorize` | `AuthorizationHandler` (param validation, `client.validate_redirect_uri` exact match, S256-only, scope validation) | `CsbAuthProvider.authorize()` → `OAuthService.begin_authorization` → returns `<issuer>/login?txn=<id>` |
| `/token` | `TokenHandler` (+`ClientAuthenticator`; all clients `none`): code↔client binding, redirect_uri equality, PKCE digest compare, grant dispatch | `load_authorization_code` (read-only), `exchange_authorization_code` (atomic consume), `load_refresh_token`, `exchange_refresh_token` |
| `/register` | `RegistrationHandler` | `register_client()` → service (allowlist/cap/rate); mutates `client_info` to public client |
| `/revoke` | `RevocationHandler` | `revoke_token()` |
| PRM | `create_protected_resource_routes(resource_url, [issuer], scopes_supported=[csb])` | extra alias `/.well-known/oauth-protected-resource` |
| AS metadata | `shared.auth.OAuthMetadata` (+ subclass adding `authorization_response_iss_parameter_supported`) | own route (`token_endpoint_auth_methods_supported=["none"]`, `client_id_metadata_document_supported`, S256, grants) |
| Bearer verification | — (`BearerAuthBackend` not used) | existing csb `AuthMiddleware` + `BuiltinAccessVerifier`; 401 gains `resource_metadata` |
| `/login*` | — | `adapters/oauth_login.py` |
| Assembly | route/CORS/body-limit patterns | `adapters/oauth_http.py::build_oauth_routes(service, cfg)` appended to the FastMCP Starlette routes (keeps its lifespan) |

SDK caveats accepted: `/token` PKCE digest compared with `!=` (public data); `/token` ignores a `resource` param (we bind to the code's resource); authorize *error* redirects carry no `iss`.

## 4. Endpoints (public paths; everything else needs a verified bearer)

| Method + path | Auth | Request | Success | Errors |
|---|---|---|---|---|
| `POST/GET/DELETE /mcp` | `Authorization: Bearer <opaque>`, verified each request | MCP | MCP | **401** `WWW-Authenticate: Bearer resource_metadata="https://<host>/.well-known/oauth-protected-resource/mcp", scope="csb"` (+`error="invalid_token"` if a token was sent); 421 bad Host |
| `GET /.well-known/oauth-protected-resource/mcp` (+ alias w/o suffix) | none | — | `{resource:"https://<host>/mcp", authorization_servers:["https://<host>"], scopes_supported:["csb"], bearer_methods_supported:["header"], resource_name:"csb"}` | — |
| `GET /.well-known/oauth-authorization-server` | none | — | `{issuer, authorization_endpoint, token_endpoint, registration_endpoint (iff allow_dcr), revocation_endpoint, scopes_supported:["csb"], response_types_supported:["code"], grant_types_supported:["authorization_code","refresh_token"], token_endpoint_auth_methods_supported:["none"], code_challenge_methods_supported:["S256"], client_id_metadata_document_supported, authorization_response_iss_parameter_supported:true}` | — |
| `POST /register` (iff `allow_dcr`) | none; cap + rate limited | RFC 7591 JSON `{client_name, redirect_uris[], grant_types, response_types, token_endpoint_auth_method, scope}` | 201 client info (`client_id` uuid4, auth method `none`, no secret) | 400 `invalid_redirect_uri` (not allowlisted), `invalid_client_metadata` (also cap/rate reached) |
| `GET /authorize` | none | `response_type=code, client_id, redirect_uri, code_challenge, code_challenge_method=S256, state, scope?, resource?` | 302 → `/login?txn=<id>` | SDK: 400 page if client/redirect invalid (never redirects to unvalidated URI); else redirect `error=…` |
| `GET /login?txn=` | txn capability (256-bit) | — | 200 HTML: bridge hostname, client name, scope, TOTP input (`inputmode=numeric autocomplete=one-time-code pattern=[0-9]{6}`), hidden `txn`,`csrf`; if consent pending also the code `K7QM-2XPD` and `csb consent K7QM-2XPD` | 400 generic "expired or unknown" |
| `POST /login` | txn + csrf | form `txn, csrf, code` (≤1 KB) | ok & no consent needed ⇒ 302 `redirect_uri?code=…&state=…&iss=https://<host>`; ok & consent pending ⇒ 200 wait page (meta refresh 3 s → `/login/wait`) | wrong/replayed code ⇒ 200 re-render, generic "invalid code"; bad csrf 400; locked 429 + `Retry-After`; expired 400 |
| `GET /login/wait?txn=&csrf=` | txn + csrf | — | wait page, or 302 to redirect_uri once consent approved (code minted + txn deleted atomically) | 400 expired |
| `POST /token` `authorization_code` | public client | `code, client_id, redirect_uri, code_verifier, resource?` | `{access_token, token_type:"Bearer", expires_in:3600, refresh_token, scope:"csb"}` | `invalid_grant` (unknown/expired/used code — **used ⇒ grant revoked + `TokenReuseDetected`**, bad verifier, redirect mismatch), `invalid_client` |
| `POST /token` `refresh_token` | public client | `refresh_token, client_id, scope?` | new access + **new** refresh; old becomes `used` | `invalid_grant` (unknown/expired/revoked; reuse ⇒ family revoked) |
| `POST /revoke` | public client | RFC 7009 `token` | 200 always | — |

Headers on every `/login*` response: `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self' <origins of allowed_redirect_uris>; frame-ancestors 'none'; base-uri 'none'` (form-action must include the redirect origin because browsers apply it to the 302 following a form POST; derived from config, test asserts), `X-Frame-Options: DENY`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`. One inline `<style>`, no scripts, no external assets. The page never echoes the TOTP value or any token.

## 5. Flow

```
Claude backend             csb (127.0.0.1 behind tunnel)                       Owner browser / host shell
POST /mcp ───────────────▶ 401 + WWW-Authenticate resource_metadata
GET PRM, AS metadata ────▶ JSON
CIMD client_id=URL  or  POST /register ─▶ 201
owner's browser ─────────────────────────────▶ GET /authorize?…&resource=… ─▶ 302 /login?txn=T
                                                                             GET /login → HTML (consent code K7QM-2XPD)
                                                                             host: csb consent K7QM-2XPD
                                                                             POST /login (TOTP) → [wait] → 302 redirect_uri?code&state&iss
claude.ai callback ◀──────────────────────────────────────────────────────────
POST /token (code, verifier, resource) ─▶ access 1 h + refresh
POST /mcp Bearer A ──────▶ verify_access(A) on every request → AccessClaims(email="owner")
POST /token refresh ─────▶ rotation; reuse ⇒ revoke grant
```

## 6. State machines (pure: `domain/token_lifecycle.py`, `domain/lockout.py`)

* **AuthTxn**: created (`consent` = `not_required`|`pending`) → [TOTP ok, consent pending] `totp_ok` → [CLI approve] `approved` ⇒ code minted + txn deleted. Any state → expired (`login_ttl_s`).
* **AuthCode**: fresh → `used` on take; fresh past ttl ⇒ unknown; take of used ⇒ `reused=True` ⇒ grant revoked.
* **Grant**: active → `revoked(reason ∈ cli|reuse|panic|off|totp_reset|client_deleted)` | expired (now ≥ created+max age).
* **Refresh token**: active → `used` (rotated). Presented while `used` ⇒ `reuse` (grant revoked) unless `now − used_at ≤ grace_s` ⇒ `reuse_in_grace` (reject only). Grant revoked/expired ⇒ `revoked`/`expired`.
* **Access token**: valid iff active ∧ now < expires ∧ grant active ∧ resource == canonical.
* `refresh_decision(token, grant, now, grace_s) -> RotateOutcome` is the single pure function both store adapters call inside their transaction.
* **Lockout**: `register_failure` appends the timestamp, drops those older than `window_s`; count ≥ max ⇒ `level+=1`, `locked_until = now + min(base_s·2^(level−1), max_s)`, failures cleared, `newly_locked=True`. Level resets on successful login or after `max_s` without failure. Every attempt touches keys `global` and `client:<id>`; refused if **either** is locked; a locked attempt never evaluates TOTP (no oracle).

## 7. Config `[auth.builtin]` (schema.py, frozen by Amendment 3)

`provider="builtin"` makes `allowed_emails`/`audience` optional; every other provider still requires them (model validator). New constants: `CLAUDE_CLIENT_METADATA_URL, OAUTH_SCOPE, OAUTH_{AUTHORIZE,TOKEN,REGISTER,REVOKE,LOGIN}_PATH, OAUTH_AS_METADATA_PATH, OAUTH_PRM_PATH, TOTP_DIGITS, TOTP_PERIOD_S`.

| Field | Type / default | Meaning |
|---|---|---|
| `allowed_redirect_uris` | tuple[str] = `(CLAUDE_REDIRECT_URI,)` | exact-match allowlist for DCR, CIMD and `/authorize`; no `*`/`#` |
| `allow_loopback_redirects` | bool = false | also `http://127.0.0.1:<port>/…`, `http://localhost:<port>/…` (testing; doctor WARN) |
| `allowed_client_metadata_urls` | tuple[str] = `(CLAUDE_CLIENT_METADATA_URL,)` | CIMD URLs ever fetched; `()` disables CIMD; https+path |
| `allow_dcr` | bool = true | enables `/register` |
| `max_clients` | 1–100 = 10 | cap on stored clients |
| `dcr_per_hour` | 1–1000 = 20 | global `/register` rate |
| `client_idle_gc_days` | 1–365 = 30 | idle DCR clients deleted by `gc` |
| `require_cli_consent_for_new_client` | bool = true | D9 |
| `consent_scope` | `grant`\|`client` = `grant` | D9 |
| `access_token_ttl_s` | 60–86400 = 3600 | |
| `session_max_age_days` | 1–365 = 30 | absolute |
| `refresh_reuse_grace_s` | 0–60 = 0 | |
| `auth_code_ttl_s` | 10–120 = 60 | |
| `login_ttl_s` | 60–900 = 300 | |
| `max_active_grants` | 1–50 = 5 | authorize refused beyond |
| `revoke_grants_on_off` | bool = false | |
| `totp_secret_file` | `~/.local/state/csb/totp.secret` | 0600 |
| `totp_label` | `csb` | otpauth issuer |
| `totp_window` | 0–1 = 1 | ± steps |
| `lockout.{client_max_failures, global_max_failures, window_s, base_s, max_s}` | 5 / 10 / 600 / 60 / 86400 | §6 |
| `store_path` | `~/.local/state/csb/oauth.db` | sqlite 0600 |

`composition.validate_providers` hook for builtin: `tunnel.hostname` non-empty, no scheme/port/path, not a placeholder; redirect URIs https (or loopback if enabled); warn on loopback.

## 8. Threat table (continues STUDY §2)

| ID | Threat | Mitigations |
|----|--------|-------------|
| O1 | Unauthenticated `/mcp` | bearer verified in store on every request, fail closed (store error ⇒ 401); only §4 public paths bypass |
| O2 | TOTP brute force | per-client + global failure windows, exponential lockout 60 s…24 h, persisted; locked attempts skip TOTP; `LoginLockedOut` audited + notify; `csb auth unlock` |
| O3 | TOTP replay | step CAS `step > last` (D8); constant-time compare across all window candidates |
| O4 | Lockout DoS | accepted: existing sessions refresh without TOTP; local `csb auth unlock`; alert |
| O5 | Open redirect / code theft | exact-match allowlist at DCR, CIMD, authorize; wildcards rejected; loopback only when explicit; SDK never redirects to unvalidated URI |
| O6 | Rogue/lookalike client | page shows client name, scope, hostname; DCR cap + rate; redirect allowlist; CIMD allowlist; per-grant CLI consent (D9) |
| O7 | Shared Claude client_id used from another Claude account | O6 consent + TOTP; `max_active_grants`; `csb sessions`; notify on `AuthorizationGranted` |
| O8 | Code interception/injection | S256 only, bound to client+redirect+challenge+resource, single use, 60 s, reuse ⇒ grant revoked |
| O9 | Stolen access token | 1 h TTL, audience bound, hashed at rest, instantly revocable |
| O10 | Stolen refresh token | rotation + reuse detection ⇒ family revoked + high notify; 30-day absolute cap |
| O11 | Token for other resource | `resource` validated at authorize, stored, compared in `verify_access` |
| O12 | Login CSRF | per-txn random `csrf`, constant-time compare, unguessable txn, CSP `form-action` |
| O13 | Clickjacking / XSS | `X-Frame-Options: DENY`, CSP, no JS, `html.escape` (client_name is attacker-controlled) |
| O14 | Secret leakage | TOTP secret 0600 + perms check, shown once; events carry ids only; hashed tokens/codes; audit/log redaction test |
| O15 | Store tampering/corruption | 0600, doctor perms check, `OAuthStoreError` ⇒ fail closed. DB write access = ability to mint, same trust as service-user compromise (T6) |
| O16 | Host-header / DNS rebinding | Host check before every route including public ones |
| O17 | AS mix-up | `iss` in redirect; issuer derived |
| O18 | SSRF via CIMD | allowlisted URLs only, https, no redirects, 5 s, ≤5 KB, `client_id` must equal URL |
| O19 | Panic/off leave sessions | panic ⇒ revoke all; `revoke_grants_on_off`; kill-switch check in facade unchanged |
| O20 | Lost TOTP device | `csb auth totp reset` (local shell, peer-cred) re-enrols + revokes all |

## 9. Architecture additions

* **Ports** (Amendment 3): `OAuthStore`, `TotpVerifier`, `ClientMetadataFetcher`, `OAuthService` + value types.
* **Domain (pure)**: `totp`, `pkce`, `lockout`, `token_lifecycle`, `redirects`, `consent`.
* **Application**: `application/oauth_service.py` `OAuthServiceImpl` (use cases register_client, begin_authorization, submit_login/poll_login, approve_consent, exchange_code, refresh, revoke_token, verify_access, list_sessions, revoke, revoke_all, totp_enrol/confirm, unlock). Layering unchanged (only domain/ports/events/errors/schema).
* **Adapters**: `oauth_store_sqlite`, `totp_file`, `client_metadata_http`, `oauth_http` (SDK `CsbAuthProvider` + routes), `oauth_login` (HTML), `builtin_verifier` (`BuiltinAccessVerifier`, `provider="builtin"`, claims `email="owner"`, `subject="owner"`, `audience=(resource,)`). `mcp_server.AuthMiddleware` gains optional `public_paths` / `resource_metadata_url` (identical behaviour when unset).
* **Composition**: `AUTH_PROVIDERS["builtin"]`, `AUTH_VALIDATORS["builtin"]`, `build_oauth(...)`, `serve()` appends OAuth routes; control ops `sessions, revoke, consent, consents, totp_enrol, totp_confirm, totp_show, unlock`; `Panic` gets optional `oauth` ⇒ `revoke_all("panic")`; `SetBridgeState` ⇒ `revoke_all("off")` iff `revoke_grants_on_off`; `Serve` periodically calls `store.gc`.
* **Events** (published after persistence):

| Event | Producer | Consumers |
|---|---|---|
| `OAuthClientRegistered` | `register_client`, `resolve_client` (CIMD first sight) | audit; notifier (default) |
| `AuthorizationGranted` | `submit_login` / `poll_login` | audit; notifier (default) |
| `TokenIssued`, `TokenRefreshed` | `exchange_code`, `refresh` | audit |
| `TokenReuseDetected` | `exchange_code`, `refresh` | audit; notifier (high) |
| `LoginFailed` | `submit_login` | audit |
| `LoginLockedOut` | `submit_login` | audit; notifier (high) |
| `SessionRevoked` | `revoke`, `revoke_all`, reuse paths | audit; notifier (high for panic/reuse) |

The event set is frozen at 8; a "login waiting for consent" push has no event (Q5) — the host sees it via `csb consent`.

## 10. CLI (amends STUDY §9)

| Command | Behaviour |
|---|---|
| `csb init` | `--auth-provider` default **builtin**; no Access/team/audience prompts for builtin; asks hostname; writes `[auth] provider="builtin"`; then TOTP enrolment (§10.1); prints connector steps (`https://<host>/mcp`, "Use Claude's published identity") |
| `csb auth totp enroll` | generate secret (control op `totp_enrol` if server up; local only if invoker == service user), print QR (`segno`), `otpauth://` URI and base32 **once**, prompt first code → `totp_confirm`; refuses if confirmed (use reset) |
| `csb auth totp reset` | confirm (`--yes`), new secret, **revokes all sessions**, clears lockouts, same display/confirm |
| `csb auth totp show-uri` | only while unconfirmed (D17); else exit 2 |
| `csb auth unlock` | clear lockouts |
| `csb sessions` | grants (short id, client name/kind, created, expires, last used) + pending consents; `--json` |
| `csb revoke <client_id\|grant_id\|prefix\|all>` | `OAuthService.revoke`; exit 19 if none |
| `csb consent [<code>]` | no arg: list pending (client, redirect host, age, code); with code: approve (case-insensitive, `-` optional); exit 18 if unknown |

Fallbacks: server down ⇒ `sessions`, `revoke`, `unlock` act on sqlite directly (like `csb off` falls back to `state.json`); `consent` needs the server.

### 10.1 Enrolment & file ownership
Same-user mode (or invoker is the service user): generate + write 0600 locally. Separate service user: `init` writes config and tells the owner to start the service then run `csb auth totp enroll`; the **server process** generates and owns the file and sends the secret once over the 0600 unix socket (peer-cred). `serve` without enrolment starts anyway (login page: "not enrolled — run `csb auth totp enroll` on the host"); doctor FAILs.

## 11. Doctor (builtin)
FAIL: TOTP not enrolled/confirmed; secret perms ≠ 0600 or owner ≠ service user (same-user: invoker); store unreadable/perms; hostname unset/placeholder; local GET of PRM and AS metadata (loopback, `Host: <hostname>`) with `issuer == https://<hostname>`, `resource == https://<hostname><path>`, S256 only; unauthenticated `POST /mcp` ⇒ 401 with `resource_metadata`; non-https redirect URI. WARN: `allow_loopback_redirects`; `max_clients > 20`; active lockout; sessions older than 80 % of max age. `--prod`: same GETs through the public hostname (https 200) + 401 challenge via tunnel.

## 12. Testing plan (nothing executed at design time)

| Layer | Content |
|---|---|
| unit/domain | RFC 6238 SHA1 vectors (T=59 ⇒ `94287082` ⇒ 6-digit `287082`); `match_step` ±1, non-digit/short/long/unicode ⇒ None; PKCE RFC 7636 App. B vector, plain/short/bad chars rejected; lockout (hypothesis: cap, decay, window); `refresh_decision` table incl. grace; `redirect_allowed` (exact only, trailing slash, case, userinfo, `//evil`, fragment, loopback flag); consent code alphabet/normalise |
| contract | `tests/contract/suites/oauth_store.py` on `FakeOAuthStore` **and** sqlite: `take_code` single-use under `asyncio.gather` ×20, `rotate_refresh` reuse revokes family, grace, `claim_totp_step` CAS race, `lookup_access` after revoke/expiry, gc, 0600, corrupt ⇒ `OAuthStoreError`, cross-connection visibility. `test_totp_verifier.py` fake vs file (perms, atomic, confirm lifecycle, 0644 ⇒ `InsecurePermissionsError`). Fetcher vs `httpx.MockTransport` (redirect refused, size cap, id mismatch) |
| application | `OAuthServiceImpl` + fakes + `FakeEventBus`: each event once, after persistence; check order in `submit_login`; lockout + notifier; DCR cap/rate/allowlist; resource binding; panic/off hooks; reset revokes |
| integration | `tests/integration/test_oauth_flow.py`: `httpx.AsyncClient(transport=ASGITransport(app), base_url="https://csb.example.com")`: 401 challenge → PRM → AS metadata → DCR → `/authorize` → GET login → POST login (TOTP from test secret) → `/token` → `/mcp` tool call → refresh rotation → reuse ⇒ revoked → `csb revoke`. Second file with the **real SDK client** `mcp.client.auth.OAuthClientProvider` over `streamablehttp_client(..., auth=provider)` (`redirect_handler` captures the URL and drives the login with httpx; `callback_handler` returns `(code, state)`); CIMD variant with `MockTransport` serving Claude's document |
| regression | `tests/regression/test_o<N>_*.py`: O1 none/garbage/other-aud/expired/revoked token; O2 lockout, exponential, survives service rebuild; O3 same TOTP twice, previous step after current; O5 evil redirect at DCR/CIMD/authorize; O8 missing/plain PKCE, wrong verifier, code reuse revokes grant, expired code; O10 refresh reuse; O11 resource mismatch; O12 missing/wrong csrf; O13 headers + escaped `<script>` client_name; O14 caplog/audit/events scanned for secret/code/token bytes; O15 corrupt db ⇒ 401; session past max age ⇒ `invalid_grant` |
| architecture | frozen hashes re-recorded; events guard (24 events with producers/consumers — **red until WP3 lands**); layering; forbidden-literal guard for new constants; AST guard: no `==`/`!=` on secrets in `domain/totp.py`, `adapters/oauth_login.py` |
| e2e | profile `builtin` (config `docker/csb/config.builtin.toml`, `tunnel.provider="none"`, hostname `csb.example.com`): `mcp-sim` talks to `http://127.0.0.1:8765` with `Host: csb.example.com`, rewrites the scheme/host of metadata URLs to loopback; registers via DCR; computes TOTP (stdlib) from a known secret file pre-written by the entrypoint (0600, owner `csb`, `confirmed:true`); approves consent through `csb consent`; runs the existing tool scenarios with the issued token; then refresh rotation, reuse, lockout, `csb revoke all`, `panic`. Existing JWT scenarios stay on the `oidc_jwt` profile. CI runs both profiles |

## 13. Compatibility
`cloudflare_access` / `oidc_jwt` paths untouched. Existing configs stay valid. Cloudflare Access in front of builtin is an unsupported combination (use `cloudflare_access` provider). `tunnel setup` skips Access/portal provisioning when `auth.provider="builtin"`.

## 14. Parallel work breakdown

Waves: **W1** WP1, WP2, WP8 · **W2** WP3, WP4 · **W3** WP5, WP6 · **W4** WP7. `ports.py` is frozen, so W2/W3 code against fakes before upstream merges. Only the owner edits a path; `composition.py` is WP5-only; `tests/fakes/ports.py` is untouched (new fakes in new files).

| WP | Model | Owns | Depends | Exact interfaces | Tests it writes |
|---|---|---|---|---|---|
| **WP1 Domain + small adapters** | sonnet | `src/csb/domain/{totp,pkce,lockout,token_lifecycle,redirects,consent}.py`; `src/csb/adapters/{totp_file,client_metadata_http}.py`; `tests/fakes/oauth_small.py`; `tests/unit/domain/test_oauth_*.py`; `tests/contract/{test_totp_verifier,test_client_metadata}.py` | — | `totp.{hotp(secret: bytes, counter: int)->str, step_at(at: datetime)->int, match_step(secret: bytes, code: str, at: datetime, window: int)->int\|None, new_secret()->bytes, b32(secret)->str, from_b32(s)->bytes, otpauth_uri(secret_b32, label, account)->str}`; `pkce.{s256(v)->str, valid_challenge(s)->bool, valid_verifier(s)->bool, verify(verifier, challenge)->bool}`; `lockout.{retry_after(state, now)->int\|None, register_failure(state, now, *, max_failures, window_s, base_s, max_s)->tuple[LockoutState, bool], register_success(state)->LockoutState}`; `token_lifecycle.{new_secret()->str, hash_secret(s)->str, grant_active(grant, now)->bool, refresh_decision(token\|None, grant\|None, now, grace_s)->RotateOutcome, access_valid(token, grant, now, resource)->bool}`; `redirects.{redirect_allowed(uri, allowed, *, allow_loopback)->bool, normalize_resource(url)->str, resources_equal(a, b)->bool}`; `consent.{new_code()->str, normalize(s)->str}`; `TotpFileVerifier(path: Path)`; `HttpClientMetadataFetcher(client: httpx.AsyncClient, allowed: Collection[str], redirect_ok: Callable[[str], bool])`; `FakeTotpVerifier`, `FakeClientMetadataFetcher` | domain unit (vectors, hypothesis); TotpVerifier contract (fake + file); fetcher contract |
| **WP2 Store** | sonnet | `src/csb/adapters/oauth_store_sqlite.py`; `tests/fakes/oauth_store.py` (`FakeOAuthStore`, same semantics, calls `refresh_decision`); `tests/contract/suites/oauth_store.py`; `tests/contract/test_oauth_store.py` | ports; WP1 `refresh_decision` (stub until merged) | `SqliteOAuthStore(path: Path)` implements `OAuthStore`; tables clients/txns/codes/grants/tokens/lockouts/registrations/meta; `journal_mode=WAL`, `busy_timeout=5000`; file created 0600 via `os.open`, perms verified; calls through `asyncio.to_thread`; every ATOMIC op `BEGIN IMMEDIATE`; any sqlite error ⇒ `OAuthStoreError`; datetimes ISO-8601 UTC | contract suite on both (§12) |
| **WP3 Application** | sonnet | `src/csb/application/oauth_service.py`; OAuth-only edits to `application/{subscribers,panic,bridge_state,serve}.py`; `tests/unit/application/test_oauth_*.py` | WP1/WP2 fakes (or inline stubs) | `OAuthServiceImpl(cfg: Config, store: OAuthStore, totp: TotpVerifier, fetcher: ClientMetadataFetcher\|None, bus: EventBus, clock: Clock)` implementing `OAuthService` with the check order of `submit_login`; success redirect = `redirect_uri?code&state&iss` (stdlib `urllib.parse`); subscribers: audit all 8 events via `event_payload`, notifier per §9 table; `Panic(…, oauth: OAuthService\|None=None)`; `SetBridgeState` revoke-on-off; `Serve` periodic `gc` | events once/after persistence; every use-case branch; threats O2/O3/O5/O6/O8/O10/O11 at service level; subscriber mapping; panic/off |
| **WP4 HTTP adapters** | sonnet | `src/csb/adapters/{oauth_http,oauth_login,builtin_verifier}.py`; `src/csb/adapters/mcp_server.py` (middleware `public_paths`, `resource_metadata_url`; `build_app(..., oauth_routes: list[Route]\|None=None)`); `tests/fakes/oauth_service.py`; `tests/unit/adapters/test_oauth_*.py`; `tests/integration/test_oauth_{flow,sdk_client}.py`; `tests/regression/test_o{1,5,8,11,12,13,16,17}_*.py` | ports; WP3 for integration (use `FakeOAuthService` until then) | `CsbAuthProvider(service)` implementing `OAuthAuthorizationServerProvider[AuthorizationCode, RefreshToken, AccessToken]` (§3); `build_oauth_routes(service: OAuthService, cfg: Config) -> list[Route]`; pure `render_login/render_wait/render_error(...) -> str`; headers §4; `BuiltinAccessVerifier(service)` (`provider="builtin"`; any failure incl. unexpected exception ⇒ `InvalidTokenError`); `builtin_extractor(headers)->str\|None` (Bearer only) | integration flow (ASGI) + real SDK client; listed regressions; unit for escaping/headers/csrf |
| **WP5 Composition + doctor** | sonnet | `src/csb/composition.py`; `src/csb/application/doctor.py`; `src/csb/cli/runtime.py`; `tests/unit/application/test_doctor_oauth.py`; `tests/unit/test_composition_builtin.py` | WP2, WP3, WP4 | registry entries + validators (§7); `build_oauth(cfg, state_dir, bus, clock)`; `App.oauth`; `serve()` passes routes/public paths/metadata URL; control ops (`sessions, revoke, consent, consents, totp_enrol, totp_confirm, totp_show, unlock`, JSON-safe) under the existing peer-uid policy; `Runtime.oauth_service()` = socket proxy or direct store+totp; doctor §11; `tunnel setup` skips Access provisioning for builtin | wiring, validators, control ops, doctor PASS/WARN/FAIL |
| **WP6 CLI + init** | sonnet | `src/csb/cli/{cmd_auth,cmd_sessions,cmd_init,main,helpers}.py`; `tests/unit/cli/test_{auth_cmds,init_builtin}.py` | WP5 | commands §10 (typer, `--json` envelope, exit codes from errors.py); QR via `segno.make(uri).terminal(compact=True)` + URI + base32 once (never in `--json` unless `--show-secret`); init default builtin + §10.1 + connector text | fake-Runtime CLI tests: enroll/confirm/reset/show-uri refusal, sessions/revoke/consent output + exit codes, non-interactive init writes valid config, secret never logged |
| **WP7 e2e + CI** | sonnet | `docker/csb/config.builtin.toml`, `docker/csb/entrypoint.sh`, `docker/mcp-sim/sim.py`, `docker/compose.e2e.yml`, `tests/e2e/**`, `.github/workflows/ci.yml` | WP1–WP6 | profile `builtin` (§12); scenarios `builtin_oauth_dance, builtin_refresh_reuse, builtin_lockout, builtin_revoke, builtin_panic_revokes` (single `SCENARIO_NAMES` stays); CI matrix over both profiles | the scenarios |
| **WP8 Docs** | haiku | `docs/{SETUP,SECURITY}.md`, `README.md`, `docs/STUDY.md` (one Amendment-3 line) | none (facts from this study) | builtin = default path (hostname only, QR enrol, "Use Claude's published identity", port 443 + Anthropic IP note), Access/oidc optional, O1–O20 summary in SECURITY, `csb sessions/revoke/consent/auth` reference, lockout recovery, lost-TOTP procedure | existing agnostic/forbidden-token guards pass |

## 15. Open questions
1. **Q1** Does Claude accept `iss` advertising when SDK error redirects omit it? Default: advertise; one constant to switch off.
2. **Q2** Does Anthropic's backend retry token/refresh requests on timeout (trips strict reuse detection)? Default grace 0; suggest 5–10 s if observed.
3. **Q3** Per-grant CLI consent every ≤30 days acceptable, or first grant only (`consent_scope="client"`)?
4. **Q4** `totp.secret` ownership needs the server running at enrolment (§10.1); alternatively allow a privileged `chown` via `ServiceUserManager`?
5. **Q5** Add a 9th event `ConsentRequested` (Amendment 4) for push on pending consent?
6. **Q6** Behind the tunnel the peer address is always loopback ⇒ no per-IP limits (only per-client + global).
7. **Q7** Support Cloudflare Access in front of builtin (service-token bypass)? Out of scope.

## 16. Citations
MCP authorization spec 2026-07-28 (`/basic/authorization`, `/authorization/client-registration`); RFC 9728, 8414, 7591, 8707, 7636, 7009, 9207, 6749/6750, 9700; OAuth 2.1 draft-13; draft-ietf-oauth-client-id-metadata-document-00; RFC 6238/4226; Claude Help Center "Get started with custom connectors using remote MCP"; `mcp` 1.25.0 source (`server/auth/**`, `client/auth/oauth2.py`).

## Amendment 4
See docs/CONTRACT-AMENDMENT-4.md: ConsentRequested event, grace default 10 s, TOTP label/account persisted at enrol, mirror guard test, refresh ordering expired-before-reuse.

## Amendment 5
See docs/CONTRACT-AMENDMENT-5.md: OAuthStore.peek_code, refresh token format accepted, consent-code plaintext rules, OAuthService.gc, locked login -> 429, event guard fixes.

## Amendment 6 addendum: consent denial
Owner denial (`csb consent <code> --deny`) sets the txn `consent="denied"` (code cleared atomically), publishes the audited `ConsentDenied` event (no code), and the browser's next poll/login ends with the OAuth `access_denied` redirect (RFC 6749 authorization error response, with `state` and `iss`). See docs/CONTRACT-AMENDMENT-6.md.
