# Setup

Fresh Linux, macOS, or WSL2 machine. Placeholders: `csb.example.com`, `prod-db`, `web-1`, `example.com`, `<owner>`, `<connector>`, `<AUD tag>`, `<team>`.

Platform notes:
- Linux and macOS: first-class.
- WSL2: supported. Needs `systemd=true` in `/etc/wsl.conf` for `csb service install`; otherwise run `csb serve` in foreground. A VM idle stop also stops the service.
- Windows native: unsupported. Use WSL2.

## 1. Prerequisites

- Python >= 3.12
- `uv` (https://docs.astral.sh/uv/getting-started/installation/)
- OpenSSH client (`ssh`)
- `cloudflared` (only for `tunnel.provider = "cloudflare"`)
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

Wizard writes `~/.config/csb/config.toml` (mode 0640), creates state/audit dirs, and generates the bridge key. Non-interactive example:

```sh
csb init --non-interactive --auth-provider cloudflare_access \
  --team-domain <team>.cloudflareaccess.com --audience "<AUD tag>" \
  --email you@example.com --tunnel-provider cloudflare \
  --hostname csb.example.com --tunnel-name my-tunnel --import-aliases prod-db,web-1
```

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

## 7. Cloudflare

csb runs its own `cloudflared` with a local ingress file (`$state/cloudflared.yml`). `csb off` removes the hostname from ingress.

### 7.1 Tunnel

Reuse an existing named tunnel or create one (`--tunnel-name`). Put the credentials path in config.

### 7.2 Access application and policy

Zero Trust → Access → Applications → Self-hosted:
- Hostname: `csb.example.com`
- Policy: **Allow**, include only your own email (owner identity). No groups, no "Everyone".
- Require MFA in the policy.

### 7.3 Managed OAuth

Enable Managed OAuth for the app. Redirect URI:

```
https://claude.ai/api/mcp/auth_callback
```

### 7.4 MCP server portal (optional)

Add the app to an MCP server portal if you want a portal URL instead of the direct one.

### 7.5 AUD tag and team domain

Copy the application **AUD tag** and team domain (`<team>.cloudflareaccess.com`) into `config.toml` (`auth.audience`, `auth.team_domain`).

### 7.6 Automated alternative

Create a scoped API token (permissions: Access Apps & Policies Edit, Tunnel Edit, DNS Edit). Store it in a 0600 file, then:

```sh
csb tunnel setup --api-token-file ~/.config/csb/cf_api_token
```

This automates DNS route, Access app + policy (owner emails + MFA), Managed OAuth, portal, and redirect URI. The token is used by the CLI only, never by the server process. Without a token, use `csb tunnel setup --no-api` (prints the steps above).

Verify:

```sh
csb tunnel status
```

## 8. Start

```sh
csb on
csb status
```

`csb status` shows tunnel, server, public reachability (an unauthenticated request must NOT get 200 from csb), recent calls, pending approvals, audit head, and drift.

## 9. Add the connector in claude.ai

1. Open https://claude.ai/customize/connectors.
2. Add custom connector: `https://csb.example.com/mcp`.
3. Complete the OAuth flow (Cloudflare Access login + MFA).
4. Name it, e.g. `csb`. Tool names become `mcp__<connector>__ssh_exec` etc.

Print client steps: `csb connector instructions --client claude`.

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
| `csb panic --yes` | off + lock + revoke steps printed (see SECURITY.md) |

### 11.1 Persistent service

```sh
csb service install --create-user   # asks to create the local service user (Linux: sudo -n useradd --system; macOS: sysadminctl); declined => degraded same-user mode with a warning
csb service status
csb service uninstall
```

Supervisors: `systemd_user` (default on Linux), `launchd` (macOS), `foreground` (`csb serve`).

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
| unauthenticated request reached csb | check Access app covers hostname; `csb off` immediately |
| JWKS unreachable | network/DNS to `<team>.cloudflareaccess.com`; csb fails closed until fixed |
| host key mismatch | do not accept blindly; verify server, then `csb alias remove` + `alias add` |
| `from=` mismatch | egress IP changed; update `egress_cidrs` + `csb target install` |
| `alias test` fails | check gate installed (`csb target status`), key line present, `from=` matches |
| audit chain broken | `csb audit verify` exit 50; treat as incident (SECURITY.md) |
| WSL2 service not running | enable `systemd=true` in `/etc/wsl.conf`, `wsl --shutdown`, or use `csb serve` |

Logs: `csb logs -n 50`, `csb logs --follow --type CommandRejected`.
