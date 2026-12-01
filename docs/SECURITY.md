# Security

Summary of the threat model and controls. Full tables: `docs/STUDY.md` §2–§3. Placeholders only: `prod-db`, `web-1`, `example.com`.

## Trust chain

Default (`auth.provider = "builtin"`):

```
Claude (connector OAuth 2.1, PKCE)
  → cloudflared tunnel (transport only)
  → 127.0.0.1 csb: OAuth AS + RS (TOTP login page, consent, bearer check on every request)
  → policy / approval
  → ssh with bridge key (from=, restrict, command=csb-gate)
  → target
```

Alternative providers (`cloudflare_access`, `oidc_jwt`): Cloudflare Access or an external IdP in front, then the same csb checks (JWT verification on every request).

Design rule: one compromised layer must not yield unapproved arbitrary execution. For `ssh_exec`, approval and the target gate still hold if the identity layer is abused.

## Threats

| ID | Threat |
|----|--------|
| T1 | Attacker reaches MCP URL directly, bypassing Access/tunnel |
| T2 | Forged, expired, or other-app JWT; JWKS poisoning or outage |
| T3 | Prompt injection makes agent run destructive or exfil commands |
| T4 | Shell injection via alias or argv |
| T5 | Alias outside allowlist; ProxyJump abuse |
| T6 | csb process compromise leads to local takeover |
| T7 | Bridge key stolen and used elsewhere |
| T8 | Replayed approval, or approval reused for different command |
| T9 | Approval fatigue, flood, DoS |
| T10 | Output bomb, hang |
| T11 | Log tampering, secret leakage in logs |
| T12 | Insecure permissions; secrets in repo; service rewrites its own policy |
| T13 | Host key spoofing (MITM) |
| T14 | Forgotten-open bridge |
| T15 | Config drift between SSOT and generated artefacts |

### Builtin OAuth threats (O1–O20)

Full design: `docs/STUDY-OAUTH.md` §8.

| ID | Threat | Controls |
|----|--------|----------|
| O1 | Unauthenticated `/mcp` | Bearer verified in store on every request; fail closed (store error ⇒ 401); only public OAuth paths bypass |
| O2 | TOTP brute force | Per-client + global failure windows; exponential lockout 60 s…24 h, persisted; locked attempts skip TOTP; `csb auth unlock` |
| O3 | TOTP replay | Monotonic step claim (`step > last`); constant-time compare |
| O4 | Lockout DoS | Accepted: existing sessions refresh without TOTP; local `csb auth unlock`; alert |
| O5 | Open redirect / code theft | Exact-match redirect allowlist at DCR, CIMD and `/authorize`; no wildcards; loopback only if explicitly enabled |
| O6 | Rogue / lookalike client | Login page shows client name, scope, hostname; DCR cap + rate limit; redirect and CIMD allowlists; per-grant CLI consent |
| O7 | Shared Claude client_id used from another Claude account | Per-grant consent + TOTP; `max_active_grants`; `csb sessions`; notification on grant |
| O8 | Code interception / injection | S256 only; code bound to client, redirect, challenge, resource; single use; 60 s; reuse ⇒ grant revoked |
| O9 | Stolen access token | 1 h TTL; audience bound; stored hashed; instantly revocable |
| O10 | Stolen refresh token | Rotation on every use; reuse ⇒ grant revoked + high-priority notice; 30-day absolute cap |
| O11 | Token for another resource | `resource` validated at authorize, stored, compared on every request |
| O12 | Login CSRF | Per-login random `csrf`, constant-time compare, unguessable transaction id; CSP `form-action` |
| O13 | Clickjacking / XSS | `X-Frame-Options: DENY`; CSP; no JavaScript; HTML escaping (client name is attacker-controlled) |
| O14 | Secret leakage | TOTP secret 0600 with permission check, shown once; events carry ids only; tokens and codes hashed; redaction tests |
| O15 | Store tampering / corruption | 0600; doctor perms check; store error ⇒ fail closed. Write access to the DB = ability to mint sessions (same trust as T6) |
| O16 | Host-header / DNS rebinding | Host check before every route, including public ones |
| O17 | Authorization-server mix-up | `iss` in redirect; issuer derived from hostname |
| O18 | SSRF via client metadata URL | Allowlisted URLs only; https; no redirects; 5 s timeout; size cap; `client_id` must equal URL |
| O19 | Panic / off leaves sessions | Panic revokes all grants; `revoke_grants_on_off`; kill-switch check unchanged |
| O20 | Lost TOTP device | `csb auth totp reset` (host shell) re-enrols and revokes all grants |

## Controls and what they mitigate

| Control | Mitigates | What it does |
|---|---|---|
| Loopback bind only (`127.0.0.1`), Host header check | T1 | Only the local tunnel agent can reach the server. Non-loopback bind is a validation error. |
| JWT verification on every request | T1, T2 | Signature via JWKS (pinned algs, no `none`/HS*), `iss`, `aud`, `exp`/`nbf` (leeway ≤30 s), identity claim in allowlist, optional MFA `amr`. Missing/invalid ⇒ 401. JWKS unreachable ⇒ deny (fail closed). |
| Dedicated unprivileged service user + systemd hardening | T6 | `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome=tmpfs` (+ explicit binds for config/state), `PrivateTmp`, no capabilities, restricted address families. |
| Alias allowlist, name regex, argv exec (no shell) | T4, T5 | Only aliases in config. No `shell=True`, no `os.system`. Local ssh run with argv list. ProxyJump only to configured aliases. |
| Own ssh config fragment (`-F`), pinned host key, no forwarding, `IdentitiesOnly`, `StrictHostKeyChecking yes` | T5, T6, T13 | User's `~/.ssh/config` never included. Host key pinned after interactive confirmation. |
| Timeout (kill process group), output cap, concurrency limit, scrubbed env | T6, T10 | Hung or large output is cut off. No `SSH_AUTH_SOCK` passed. |
| Read/exec classification, deny patterns | T3 | Only allowlisted read-only argv runs without approval. Deny patterns block even with approval. Metacharacters are never "read". |
| One-time approval bound to hash of alias + argv + request id, TTL | T3, T8 | Execution re-hashes the actual argv right before spawn. Replayed or changed command is refused. |
| Target `csb-gate` (`command=` in authorized_keys) | T3, T6, T7 | Second, target-side policy. Args hex-encoded, never shell-interpreted. `gate.conf` is written with `mode=enforce`: `deny_patterns` are always enforced target-side, even if local approval is bypassed (read rules are informational; `readonly` mode remains available by hand). Fail-closed: without `/etc/csb/gate.conf` the gate refuses every command (the installer always writes it). |
| authorized_keys `from=` + `restrict` | T7 | Key only works from your egress IP; no pty, forwarding, agent, or X11. |
| Key file 0600, service-owned, `csb key rotate` | T7 | Limits local theft; rotation invalidates old key. |
| Rate limit per caller, max concurrent, max 5 pending approvals | T9 | Excess calls are rejected and logged. |
| Append-only audit with hash chain, `csb audit verify` | T11 | Tampering breaks chain (exit 50). |
| Redaction before audit and notifications | T11 | Configured secret patterns removed from argv/output in logs and pushes. Args truncated. |
| Config perms check (0640, not writable by service user), `.gitignore` for keys/tokens | T12 | Loader refuses world-readable/writable or group-writable config and wrongly owned keys. Config holds paths and IDs only. |
| Kill switch (`csb off`, `csb panic`) checked per request | T14 | Unreadable state ⇒ disabled. Panic locks until `csb on --clear-panic`. |
| SSOT + generators + drift detection | T15 | Generated files carry a hash header; drift is a validation failure. |
| Cloudflare Access app: owner email only, MFA required, Managed OAuth (alternative provider only) | T1, T2 | Identity gate at the edge. |
| Builtin OAuth + TOTP (default) | T1, T2, O1–O20 | csb verifies an opaque bearer on every request; TOTP login with lockout; per-grant CLI consent; 1 h access tokens; rotating refresh tokens; 30-day session cap; panic revokes all. |
| API token scope limits and 0600 file | T12 | Token is CLI-only, never read by the server. |

## Residual risks

| Risk | Why it remains | What reduces it |
|---|---|---|
| Authenticator device lost or stolen (builtin) | Whoever holds a valid TOTP code can start a login. A new grant still needs CLI consent, but an existing grant refreshes without TOTP for up to 30 days. | Recover from the machine: `csb auth totp reset --yes` (revokes all grants, new secret, re-scan). Keep the device locked (phone PIN / biometrics). |
| Shared Claude client_id (builtin) | Claude uses one published client_id for every Claude user. Another Claude account can request a grant for your server. | Each new grant needs TOTP on the page and `csb consent <code>` on the host; check `csb sessions` for unknown grants; `csb revoke <grant_id>`. |
| TOTP secret file read by another local user | Secret file owner can generate codes. | 0600, perms checked by doctor; file owned by service user. |
| Lockout DoS (builtin) | An attacker can trigger lockouts and block new logins (existing sessions still work). | `csb auth unlock`; alerts on `LoginLockedOut`. |
| IdP account compromise (your Google/Cloudflare/claude.ai account, alternative providers) | Identity is the first gate. An attacker with your session can pass Access and OAuth. Approval still applies to `ssh_exec`. | MFA on IdP and Access; hardware keys; keep `csb off` when idle; watch ntfy; revoke sessions in IdP if suspicious. |
| Approving a bad command | A human can approve a harmful argv that looks normal. | Read alias and exact argv before approving; use `csb pending`; keep `ttl_s` short; use `deny_patterns`; use `csb-gate` read-only mode on critical targets. |
| Session expiry while waiting | Cloud session may expire before approval. Approval then times out (deny). | Approve promptly; re-run; use `ssh_poll` to resume an approved request within its TTL. |
| Local machine compromise | csb runs as your user for the admin path and holds the bridge key. | Full-disk encryption; OS updates; service user; key 0600. |
| Target user with broad rights | Gate limits csb, not what the target account can do through an approved command. | Use a least-privilege target user with no sudo (create it yourself). |
| Egress IP changes | `from=` blocks the key; no unauthorized access, but outage. | Update `egress_cidrs` and reinstall gate; doctor WARNs. |
| Host key rotation on target | Pinned key mismatch blocks connections (by design). | Verify out of band, then re-pin. |
| Accidental `ssh_read` of sensitive data | On aliases with `read_without_approval = true`, allowlisted read output returns to the client without approval. | Keep read allowlist minimal; `ssh_read` needs approval unless the alias sets `read_without_approval = true` — leave it off for sensitive hosts; use redaction patterns. |

## Revocation runbook

Use the first step that fits. Do steps in order when compromise is suspected.

1. **Stop everything now**
   ```sh
   csb panic --yes
   ```
   Disables the bridge, revokes all connector grants (builtin), locks the server, and renames/`chmod 000`s the key. Server refuses even if started. Resume only with `csb on --clear-panic` after investigation. Revoked grants must be approved again (TOTP + `csb consent`).

2. **Remove the key from targets** (per alias)
   ```sh
   csb target uninstall prod-db
   ```
   If the CLI is unavailable, manually delete the marker block (or the `csb-bridge@<host>` line) from the target's `~/.ssh/authorized_keys` (or the target user's file), and delete `/usr/local/sbin/csb-gate` and `/etc/csb/gate.conf`.

3. **Revoke sessions and the connector**
   ```sh
   csb sessions              # list grants and pending consents
   csb revoke all            # revoke every grant (works without the server)
   ```
   Then in Claude Desktop, Settings → Connectors → remove the custom connector `csb`. Client-side rules in `.claude/settings.json` can stay.

4. **Lock the login**
   - Builtin: `csb auth totp reset --yes` on the host (new secret; revokes all grants; clears lockouts). Re-enrol by scanning the new QR code.
   - Alternative providers: in Cloudflare Zero Trust, disable or delete the Access application for the csb hostname. Revoke Managed OAuth tokens if available. Rotate or revoke the scoped API token if it was used (dashboard → API Tokens).

5. **Tear down the tunnel route**
   ```sh
   csb tunnel status
   csb off
   ```
   Remove the DNS route for the csb hostname if it remains.

6. **Rotate the bridge key**
   ```sh
   csb key rotate --commit
   csb target install prod-db --via prod-db   # reinstalls with the new key line
   csb alias test prod-db
   ```
   Old key is invalid once its authorized_keys line is removed (step 2).

7. **Check the audit trail**
   ```sh
   csb audit verify          # exit 50 => chain tampered; preserve file
   csb logs -n 200
   ```
   Preserve `audit.jsonl` before any cleanup. Review `CommandRequested`, `ApprovalGranted`, `CommandStarted` records for the incident window.

8. **Rotate IdP and provider credentials** if the account itself may be compromised (password, MFA devices, sessions). For builtin, also re-check the authenticator device and run `csb auth totp reset --yes` if it may be cloned.

9. **Resume** only after steps 1–8 are complete and `csb doctor --strict` passes:
   ```sh
   csb on --clear-panic
   ```

## Operator checklist

- MFA enabled on IdP and Cloudflare account.
- Builtin (default): TOTP enrolled and confirmed; `csb sessions` reviewed; secret file 0600.
- Alternative providers: Access policy owner email only; MFA required.
- Config file 0640; key 0600; token file 0600.
- `from=` set to your egress IP; re-check after network changes.
- `.claude/settings.json` asks on `ssh_exec`.
- `csb off` when not in use; idle auto-off (`[bridge] idle_auto_off_minutes`, default 120).
- Targets use a dedicated user without sudo.
- `csb doctor` clean before relying on the bridge.

### Audit single-writer / archived forks
Every audit append takes an exclusive `flock` on `audit.jsonl.lock` (0600) and re-reads the real tail from disk (no cached head); rotation happens under the same lock, so server and CLI processes cannot fork the chain. A segment found forked is moved aside (never edited/deleted) as `audit.jsonl.forked-<UTC>`; `csb audit verify` reports it as "archived, known fork at seq N" without failing the live chain. The new chain's first record (`AuditChainAnchor`) carries the archived file's sha256.
