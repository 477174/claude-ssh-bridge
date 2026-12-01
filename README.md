# claude-ssh-bridge (`csb`)

Let an MCP client (for example Claude Desktop or a Claude Code cloud session) run SSH commands on your own servers, through your own machine. Aliases come from your SSH config. Nothing outside the read allowlist runs until you approve it in your terminal, and the server itself refuses anything that was not approved.

```
MCP client ──OAuth 2.1 + TOTP login──> tunnel ──> csb (your machine)
                                                    │ approval in your terminal
                                                    ▼
                                    signed one-time ticket ──ssh──> csb-gate (on the server)
```

## Security model

- Approval happens only in your terminal (`csb approve <id>`). The card shown in the client is informational.
- The server-side gate (`csb-gate`, POSIX `sh`) refuses any command without a valid one-time signed ticket, even if csb itself were compromised.
- Secrets (bridge key, ticket keys, TOTP, tunnel credential) are encrypted at rest. After a reboot or crash the bridge is LOCKED until you run `csb on` and enter the passphrase. Remote start is impossible.
- Login needs TOTP; every new grant also needs `csb consent <code>` on the host.
- `csb panic` turns everything off, locks, and revokes grants and keys.
- The audit log is append-only and hash-chained (`csb audit verify`).

Details, threat model and residual risks: [docs/SECURITY.md](docs/SECURITY.md).

## Requirements

- Linux, macOS or WSL2 (WSL2 needs `systemd=true` for the service).
- Python 3.12, `uv`, `ssh`.
- `cloudflared` and a Cloudflare named tunnel (or your own reverse proxy) with a public HTTPS hostname.
- SSH admin access to each target (used once to install the gate), and a least-privilege target user you create yourself.

## Quickstart

```sh
uv tool install git+https://github.com/<owner>/claude-ssh-bridge   # 1. install
sudo csb setup                                                      # 2. guided setup: service user, tunnel, vault, TOTP, targets, connector (re-run any time; --check inspects)
csb on | csb off | csb status                                       # 3. daily: switch the bridge on (passphrase) / off / look
csb pending --watch                                                 # 4. live view of approval requests (a approve, d deny, n next)
csb approve <id>                                                    # 5. approve one request from your terminal
```

Walkthrough with the real prompts and fix hints: [docs/SETUP.md](docs/SETUP.md).

### Advanced: manual setup

Order matters: installing the gate on a target needs the UNLOCKED daemon, so it comes after `csb on`.


```sh
# as your user
CSB_OWNER=<owner> sh install.sh                # or: uv tool install git+https://github.com/<owner>/claude-ssh-bridge
csb init                                       # hostname, unlock passphrase, bridge key, TOTP QR (scan once)
csb alias add prod-db                          # import from ssh config, pin host key (confirm fingerprint)
cloudflared tunnel route dns my-tunnel csb.example.com   # once per hostname
csb tunnel status                              # verify tunnel config

# as root, only if csb runs as a separate service user
sudo csb service install --create-user --no-start   # installs /opt/csb, systemd unit, /etc/csb pointers
sudo csb service harden                        # unit sandboxing, append-only audit segments (--check = read-only report)

# as your user (or via sudo with a service user)
csb on                                         # first run: sets your passphrase (creates the vault), unlocks, offers TOTP enrolment (QR, default yes)
csb auth totp enroll                           # only if you declined the offer in `csb on`
csb target install prod-db --via prod-db       # per alias; needs UNLOCKED daemon (--dry-run to review)
csb alias test prod-db                         # expect: csb-gate ok
csb doctor                                     # all checks should pass
```

Single-user setups skip the root block. `csb secrets encrypt` stays available as an explicit command (e.g. `--rotate`). `csb service install` without `--no-start` also installs a persistent service. Full walkthrough: [docs/SETUP.md](docs/SETUP.md).

## Connect Claude

1. Claude Desktop: Settings → Connectors → Add custom connector → `https://csb.example.com/mcp` (`csb connector instructions --client claude` prints the steps).
2. In the browser login page enter the 6-digit TOTP code.
3. The page shows a consent code. On the host run `csb consent <code>` (`csb consent` alone lists pending ones).

Recommended `.claude/settings.json` (replace `csb` with your connector name):

```json
{
  "permissions": {
    "ask": ["mcp__csb__ssh_exec"],
    "allow": ["mcp__csb__ssh_read", "mcp__csb__ssh_list_aliases"]
  }
}
```

## Daily use

```sh
csb on                  # unlock + start (also after every reboot)
csb off                 # cut ingress, lock
csb status              # state, tunnel, reachability, pending, audit head, drift
csb pending [--wait]    # pending approvals (alias + exact argv)
csb approve <id>        # unique prefix >= 6 chars
csb deny <id>
csb panic --yes         # off + lock + revoke everything; then `csb tunnel rotate-credential` and `csb on --clear-panic`
csb logs -n 50          # audit tail (--follow)
csb audit verify        # check hash chain (exit 50 = incident)
csb doctor              # health checks (--json)
csb sessions            # grants; `csb revoke all|grant <id>|client <id>`
```

## Maintenance

- Public IP changed: `csb target refresh-source <alias>` (or `--all`).
- Rotate ticket key: `csb target rotate-ticket-key <alias>`.
- Rotate tunnel credential: `csb tunnel rotate-credential` (required after panic).
- Clean installer backups: `csb target prune-backups <alias> --dry-run`, then without `--dry-run`.
- Lost phone: `csb auth totp reset --yes` (revokes all sessions), re-scan the QR.
- Lost passphrase: no recovery. `csb secrets reset` destroys the vault; re-provision key, ticket keys, TOTP and tunnel credential.
- Login lockout: `csb auth unlock`.

## Command reference

| Command | Purpose |
|---|---|
| `init` | First-time wizard (config, passphrase, key, TOTP) |
| `on` / `off` | Enable (unlock + start) / disable the bridge; `on --clear-panic` resumes after panic |
| `panic` | off + lock + revoke key and grants |
| `status` | State, tunnel, reachability, pending, audit head, drift |
| `serve` | Foreground server (used by the service unit) |
| `pending` / `approve` / `deny` | List / approve / deny pending commands |
| `consent` | List or approve (`--deny`) pending connector grants |
| `logs` | Audit tail |
| `sessions` / `clients` | Connector grants and pending consents / registered OAuth clients |
| `revoke` | `all`, `client <id>`, `grant <id>` |
| `doctor` | Health checks |
| `config show\|validate\|set\|edit\|apply` | Config as single source of truth |
| `alias add\|remove\|list\|test` | Allowed SSH aliases |
| `key generate\|rotate\|show-pub` | Bridge ssh key |
| `secrets encrypt\|set-passphrase\|reset` | Encrypted vault |
| `target install\|uninstall\|status\|plan\|authorized-key` | Gate and restricted key on a target |
| `target refresh-source\|rotate-ticket-key\|prune-backups` | Target maintenance |
| `tunnel setup\|status\|rotate-credential` | Tunnel provisioning, status, credential rotation |
| `service install\|harden\|uninstall\|status` | Supervised service and hardening (root) |
| `audit verify` | Audit hash-chain integrity |
| `auth totp enroll\|reset\|show-uri`, `auth unlock` | TOTP enrolment, lockout clearing |
| `connector instructions` | Client setup steps |

Run `csb <command> --help` for flags.

## Docs

- [docs/SETUP.md](docs/SETUP.md): step-by-step setup, troubleshooting, alternative identity providers.
- [docs/SECURITY.md](docs/SECURITY.md): threat model, controls, revocation runbook.
- [docs/STUDY-HARDENING.md](docs/STUDY-HARDENING.md), [docs/STUDY-OAUTH.md](docs/STUDY-OAUTH.md), [docs/STUDY.md](docs/STUDY.md): design studies.

## Status

Tested. The merge gate is ruff and mypy (strict) plus unit, contract, architecture, regression, integration and end-to-end tests (including docker). Version is as declared in `pyproject.toml`.
