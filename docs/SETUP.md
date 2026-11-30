# Setup

Fresh Linux, macOS, or WSL2 machine. Placeholders: `csb.example.com`, `prod-db`, `web-1`, `example.com`, `<owner>`, `<connector>`, `<AUD tag>`, `<team>`.

Default path: `auth.provider = "builtin"`. csb is its own OAuth 2.1 authorization server and checks a TOTP code from your authenticator app. You need no identity provider, no Cloudflare Access, and no Cloudflare API token. Only a tunnel to csb is required. Alternatives (Cloudflare Access, OIDC JWT) are in §14.

Platform notes:
- Linux and macOS: first-class.
- WSL2: supported. Needs `systemd=true` in `/etc/wsl.conf` for `csb service install`; otherwise run `csb serve` in foreground. A VM idle stop also stops the service.
- Windows native: unsupported. Use WSL2.

## 1. Prerequisites

- Python >= 3.12
- `uv` (https://docs.astral.sh/uv/getting-started/installation/)
- OpenSSH client (`ssh`)
- `cloudflared`, with an existing named tunnel or permission to create one, and a DNS name in a zone you control (default transport)
- An authenticator app that supports TOTP (RFC 6238), e.g. Google Authenticator, 1Password, Aegis
- Git access to the private repository (`git` + credentials for `github.com/<owner>/claude-ssh-bridge`)

## 2. Install

Option A, installer script:

```sh
CSB_OWNER=<owner> sh install.sh
```

`install.sh` checks python, uv, ssh (fatal) and cloudflared (warning), then runs `uv tool install git+https://github.com/<owner>/claude-ssh-bridge`.

Option B, direct:

```sh
uv tool install git+https://github.com/<owner>/claude-ssh-bridge
csb --version
```

## 3. Initialise

```sh
csb init
```

The wizard:
1. Asks for the public hostname, e.g. `csb.example.com` (no scheme, port or path).
2. Writes `~/.config/csb/config.toml` (mode 0640) with `[auth] provider = "builtin"`.
3. Creates state/audit dirs and generates the bridge key (§5 can be run later).
4. Enrols TOTP (§3.1).

Non-interactive form (enrol afterwards, §3.1):

```sh
csb init --non-interactive --hostname csb.example.com --tunnel-name my-tunnel --import-aliases prod-db,web-1
csb auth totp enroll
```

Check:

```sh
csb config validate --strict
```

### 3.1 TOTP enrolment (scan the QR code)

`csb init` and `csb auth totp enroll` print a QR code, an `otpauth://` URI and the base32 secret. They are shown **once**. Scan the QR code with your authenticator app (or enter the base32 secret manually). Then type the 6-digit code the app shows. csb asks for one code to confirm; enrolment is complete when it matches.

- Enrolment refuses to run if TOTP is already confirmed. Use `csb auth totp reset` (§3.2).
- While enrolment is unconfirmed, `csb auth totp show-uri` prints the URI again. After confirmation it exits 2.
- The secret file is `totp_secret_file` (default `~/.local/state/csb/totp.secret`, mode 0600).
- `csb serve` starts without enrolment, but the login page says "not enrolled" and `csb doctor` FAILs.

### 3.2 TOTP maintenance

| Command | Effect |
|---|---|
| `csb auth totp enroll` | First-time enrolment (refused once confirmed). |
| `csb auth totp show-uri` | Re-show the URI while unconfirmed only; exit 2 otherwise. |
| `csb auth totp reset --yes` | New secret, **revokes all sessions**, clears lockouts. Re-enrol by scanning the new QR code. Run it on the host shell. |
| `csb auth unlock` | Clear login lockouts (§3.3). |

Use `reset` when you lose the authenticator device (SECURITY.md, residual risks).

### 3.3 Tokens, sessions, lockout

- Access token: 1 hour. Refresh token: rotates on every use; reuse of an old refresh token revokes that grant.
- Session: absolute maximum 30 days per grant (`session_max_age_days`). After that the connector needs a new login (TOTP + consent).
- Login lockout: 5 failures per client or 10 global within 600 s triggers exponential lockout, 60 s up to 24 h. Locked attempts are refused before the code is checked. Existing sessions keep refreshing without TOTP.
- Clear a lockout with `csb auth unlock` (host shell). Otherwise it expires on its own.

Check:

```sh
csb config validate --strict
```

## 4. Aliases and host key pinning

Aliases come from your SSH config. csb never reads `~/.ssh/config` at runtime; it only imports at `alias add`.

```sh
csb alias add prod-db                 # ssh -G + keyscan; shows SHA256 fingerprint
csb alias add web-1 --host web.example.com --user deploy --egress-cidr 198.51.100.7/32
csb alias list
```

At `alias add` you must confirm the host key fingerprint interactively (or pass `--yes-fingerprint SHA256:...` after checking it out of band). The fingerprint and the full host key (`host_key`) are pinned in config; the known_hosts file is generated from `host_key` and is part of drift detection. Verify it matches the server (`ssh-keygen -lf` on the server's `/etc/ssh/ssh_host_ed25519_key.pub`).

Set `egress_cidrs` to your machine's public egress IP (`/32`). It becomes `from=` in the target's authorized_keys. `from=` is required: an alias with empty `egress_cidrs` is refused unless you set `allow_any_source = true` on it (then the key has no `from=` and csb warns). csb determines its public egress IP with an https GET to `[bridge] egress_check_url` (default `https://api.ipify.org`, a neutral public "what is my IP" service; replace it with your own endpoint if you prefer). Each alias is checked at call time against its `egress_cidrs`; mismatch, or an IP that cannot be determined (fail closed), refuses that alias (`egress_mismatch`, reason `mismatch`/`unknown`). `egress_check_url = ""` disables the check and is only valid if EVERY alias has `allow_any_source = true`.

## 5. Bridge key

```sh
csb key generate          # ed25519, 0600, service-owned
csb key show-pub
```

Rotate later with `csb key rotate` (see SECURITY.md runbook).

## 6. Install the gate on each target

Per alias:

```sh
csb target install prod-db --via prod-db --dry-run   # review diff and commands
csb target install prod-db --via prod-db             # confirm prompt
csb alias test prod-db                               # expect: csb-gate ok
```

- `--via` uses your existing access to the server. csb does not get new credentials.
- Installs `/usr/local/sbin/csb-gate` (root 0755), `gate.conf` (`/etc/csb/gate.conf`; always written — the gate refuses to run without it), and one restricted `authorized_keys` line:
  `from="<egress>",restrict,command="/usr/local/sbin/csb-gate" ssh-ed25519 AAAA… csb-bridge@<host>`
- `gate.conf` is written with `mode=enforce`: your `deny_patterns` are ALWAYS enforced on the target (defence in depth: even if local approval were bypassed); read patterns are informational. Use a least-privilege target user (create it yourself; csb does not create target users).
- Idempotent: marker block; re-running updates in place. `csb target uninstall prod-db` reverses it.
- Check: `csb target status prod-db`.

## 7. Tunnel

csb runs its own `cloudflared` with a local ingress file (`$state/cloudflared.yml`). `csb off` removes the hostname from ingress. The tunnel only carries traffic; it does not authenticate anyone. Authentication is done by csb (§9).

Requirements: HTTPS on port 443 for `https://<hostname>`. Claude connects from Anthropic's servers, so an IP allowlist at the edge cannot be used.

### 7.1 Reuse a named tunnel

Reuse an existing named tunnel (or create one once with `cloudflared tunnel create my-tunnel`). Put the tunnel name (`--tunnel-name`) and credentials path in config.

### 7.2 DNS route

```sh
cloudflared tunnel route dns my-tunnel csb.example.com
```

Run once per hostname. No Cloudflare API token and no dashboard step is needed.

### 7.3 Verify

```sh
csb tunnel status
```

Next: `csb on` (§8).

## 8. Start

```sh
csb on
csb status
```

`csb status` shows tunnel, server, public reachability (an unauthenticated request must NOT get 200 from csb; it gets 401 with a `WWW-Authenticate` challenge), recent calls, pending approvals, pending consents, audit head, and drift.

## 9. Add the connector in Claude Desktop

1. Open Claude Desktop → Settings → Connectors → **Add custom connector**.
2. URL: `https://csb.example.com/mcp`. If asked for OAuth client details, choose **Use Claude's published identity** (recommended). No client ID or secret is needed.
3. Claude opens the csb login page in your browser. Enter the 6-digit code from your authenticator app and submit.
4. If this is a new grant, the page shows a consent code (e.g. `K7QM-2XPD`) and waits. On the host run:
   ```sh
   csb consent K7QM-2XPD
   ```
   The page then continues and returns you to Claude. `csb consent` without a code lists pending requests.
5. Connector shows as connected. Name it, e.g. `csb`. Tool names become `mcp__<connector>__ssh_exec` etc.

Print client steps: `csb connector instructions --client claude`.

Note: `csb init` prints the same steps. `csb consent` needs csb running (§8).

### 9.1 Sessions, consent, revocation

| Command | Effect |
|---|---|
| `csb sessions` | Grants (short id, client name, created, expires, last used) and pending consents. `--json` for scripts. |
| `csb consent` | List pending consent requests (client, redirect host, age, code). |
| `csb consent <code>` | Approve one pending grant (case-insensitive; dash optional). Exit 18 if unknown. |
| `csb revoke <client_id\|grant_id\|prefix\|all>` | Revoke matching grants. Exit 19 if none. |

- Every new grant needs TOTP on the page plus `csb consent <code>` on the host. Refresh needs neither until the 30-day maximum.
- `csb sessions` and `csb revoke` work when csb is down (they act on the state database directly). `csb consent` needs csb running.
- `csb off` keeps grants unless `revoke_grants_on_off = true`. `csb panic` always revokes all grants.

## 10. Client-side ask rules

In the project's `.claude/settings.json` (replace `<connector>` with the connector name, e.g. `csb`):

```json
{
  "permissions": {
    "ask": ["mcp__<connector>__ssh_exec"],
    "allow": ["mcp__<connector>__ssh_read", "mcp__<connector>__ssh_list_aliases"]
  }
}
```

`ssh_exec` always prompts. This is a second layer; csb approvals still apply server-side.

## 11. Daily operations

| Command | Effect |
|---|---|
| `csb on` | enable (server + ingress) |
| `csb off` | disable: ingress cut, server stopped |
| `csb on --clear-panic` | resume after `csb panic` |
| `csb status` | state, reachability, pending, audit head |
| `csb sessions` | connector sessions and pending consents |
| `csb panic --yes` | off + lock + revoke all grants + revoke steps printed (see SECURITY.md) |

### 11.1 Persistent service

```sh
csb service install --create-user   # asks to create the local service user (Linux: sudo -n useradd --system; macOS: sysadminctl); declined => degraded same-user mode with a warning
csb service status
csb service uninstall
```

Supervisors: `systemd_user` (default on Linux), `launchd` (macOS), `foreground` (`csb serve`).

With a separate service user, `csb init` tells you to start the service and then run `csb auth totp enroll`; the server process generates and owns the secret file.

### 11.2 Idle auto-off

Config: `[bridge] idle_auto_off_minutes = 120` (default; `0` disables). After that many minutes without an MCP tool call the bridge turns itself off (same as `csb off`). Re-enable with `csb on`.

## 12. Approvals

`ssh_exec` needs approval. Channels (`approval.channels`, default `["elicitation", "cli"]`):
- `elicitation`: approval card in the client (if the client supports MCP elicitation).
- `cli`: from your terminal.
- `ntfy` (or `telegram`, `webhook`): push notification only (webhook is notify-only; it cannot approve).

Terminal:

```sh
csb pending                    # id, alias, exact argv, code, expiry
csb approve <id-prefix>        # unique prefix, >= 6 chars
csb deny <id-prefix>
csb pending --wait             # block until a request arrives
```

Check the alias and exact argv before approving. Approval expires after `approval.ttl_s` (default 120 s) and is one-time. Re-running the same command needs a new approval.

ntfy setup: put the topic (unguessable, treat as secret) in `~/.config/csb/ntfy_topic` (0600) and set `approval.ntfy.topic_file`.

## 13. Troubleshooting

Start with:

```sh
csb doctor
csb doctor --json
```

`PASS|WARN|FAIL` per check with remediation. Common findings:

| Finding | Fix |
|---|---|
| config perms too open | `chmod 0640 ~/.config/csb/config.toml`; not group-writable by service user |
| config drift | `csb config apply`, then `csb config validate --strict` |
| tunnel agent missing | install `cloudflared`, re-run `csb tunnel status` |
| unauthenticated request reached csb | `csb off` immediately; check the tunnel ingress and hostname |
| TOTP not enrolled | `csb auth totp enroll` (host shell) |
| login page says "not enrolled" | same as above; then `csb status` |
| login returns 429 (locked out) | wait for `Retry-After`, or `csb auth unlock` on the host; see §3.3 |
| connector waits on consent | `csb consent` to list, then `csb consent <code>` |
| lost authenticator device | `csb auth totp reset --yes` on the host (revokes all sessions); re-scan (§3.2) |
| connector reconnect asks for login after 30 days | expected (`session_max_age_days`); log in and approve consent again |
| host key mismatch | do not accept blindly; verify server, then `csb alias remove` + `alias add` |
| `from=` mismatch | egress IP changed; update `egress_cidrs` + `csb target install` |
| `alias test` fails | check gate installed (`csb target status`), key line present, `from=` matches |
| audit chain broken | `csb audit verify` exit 50; treat as incident (SECURITY.md) |
| WSL2 service not running | enable `systemd=true` in `/etc/wsl.conf`, `wsl --shutdown`, or use `csb serve` |

Logs: `csb logs -n 50`, `csb logs --follow --type CommandRejected`.

## 14. Alternative: external identity provider

Optional. Use only if you already run an identity provider and do not want csb's own login. `auth.provider` is then `cloudflare_access` or `oidc_jwt`. Builtin is the default and needs none of this.

### 14.1 Cloudflare Access

Zero Trust → Access → Applications → Self-hosted:
- Hostname: `csb.example.com`
- Policy: **Allow**, include only your own email (owner identity). No groups, no "Everyone".
- Require MFA in the policy.
- Enable Managed OAuth for the app. Redirect URI: `https://claude.ai/api/mcp/auth_callback`
- Optional: add the app to an MCP server portal for a portal URL.
- Copy the application **AUD tag** and team domain (`<team>.cloudflareaccess.com`) into `config.toml` (`auth.audience`, `auth.team_domain`).

Non-interactive:

```sh
csb init --non-interactive --auth-provider cloudflare_access \
  --team-domain <team>.cloudflareaccess.com --audience "<AUD tag>" \
  --email you@example.com --tunnel-provider cloudflare \
  --hostname csb.example.com --tunnel-name my-tunnel --import-aliases prod-db,web-1
```

Automated alternative (needs a scoped API token: Access Apps & Policies Edit, Tunnel Edit, DNS Edit). Store it in a 0600 file, then:

```sh
csb tunnel setup --api-token-file ~/.config/csb/cf_api_token
```

This automates DNS route, Access app + policy (owner emails + MFA), Managed OAuth, portal, and redirect URI. The token is used by the CLI only, never by the server process. Without a token, use `csb tunnel setup --no-api` (prints the steps above). `csb tunnel setup` skips Access provisioning when `auth.provider = "builtin"`.

Connector: `https://csb.example.com/mcp` and complete the Cloudflare Access login + MFA when claude.ai asks.

Do not put Cloudflare Access in front of builtin; that combination is unsupported.

### 14.2 OIDC JWT

Set `auth.provider = "oidc_jwt"` with the issuer, audience and allowed identities in config. csb verifies the JWT on every request (SECURITY.md, T2).
