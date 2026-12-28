# claude-ssh-bridge (`csb`)

[![CI](https://github.com/477174/claude-ssh-bridge/actions/workflows/ci.yml/badge.svg)](https://github.com/477174/claude-ssh-bridge/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-3776AB.svg)](pyproject.toml)

Let a Claude client (Claude Desktop, claude.ai, or a Claude Code cloud session) run SSH commands on your own servers, through your own machine. Aliases come from your `~/.ssh/config`. Commands run exactly as if you typed `ssh <alias> <cmd>`. Servers are not modified.

```
Claude client ──OAuth 2.1 + TOTP login──> tunnel ──> csb serve (service user, sandboxed)
                                                        │ unix socket (peer-checked)
                                                        ▼
                                          csb-executor (runs as you) ──ssh <alias>──> your servers
```

## Model

- Targets are never touched: no agent key, no `authorized_keys` line, nothing in `/etc/csb` on servers.
- Commands use your existing ssh access (`~/.ssh/config`, keys, agent, `known_hosts`).
- The bridge is OFF until you run `csb on`. `csb off`, idle auto-off (default 120 min) and `csb panic` turn it off and revoke all connector grants.
- Login needs TOTP. No per-grant prompt: the code alone authorizes the connector.
- No passphrase, no vault, no ssh-agent.

Threat model and residual risks: [docs/SECURITY.md](docs/SECURITY.md). Upgrading from the old model: [docs/MIGRATION.md](docs/MIGRATION.md).

## Security Architecture Highlights

- **Two-process privilege split with `SO_PEERCRED`:** `csb serve` runs sandboxed as an unprivileged service user (no SSH keys, no access to your home directory) and talks to `csb-executor` over a Unix socket whose caller UID is attested by the Linux kernel (`SO_PEERCRED`) — not a stealable shared secret.
- **Root-owned, fail-closed allowlist:** `csb-executor` reads its alias allowlist from root-owned config with strict permission checks, so even a compromised daemon cannot widen allowed hosts or flip the bridge ON.
- **Built-in OAuth 2.1 + TOTP:** Pure ASGI auth middleware enforces uncached verification on every request, `Host` header validation, PKCE (`S256`), hashed tokens, refresh-token rotation with reuse detection, lockout, and `cf-connecting-ip` trust restricted strictly to loopback peers behind Cloudflare.
- **Tamper-evident audit log:** `ChainedAudit` appends hash-chained JSONL records under `flock` + `fsync` and never records command output.
- **Always-OFF on boot:** ON state is bound to the kernel `boot_id`, so any reboot or WSL shutdown revokes the active state until you explicitly run `csb on`.
- **Safe subprocess execution:** `ssh` is invoked via `create_subprocess_exec` (no shell), in its own process group (`start_new_session=True`), with capped output pipes and `killpg` termination on timeout or output overflow.

## Requirements

- Linux (systemd) or WSL2 with `systemd=true`.
- Python 3.12, `uv`, `ssh`.
- `cloudflared` and a Cloudflare named tunnel with a public HTTPS hostname.
- Working `ssh <alias>` from your own account for every alias you expose.

## Quickstart

```sh
uv tool install git+https://github.com/477174/claude-ssh-bridge   # 1. install (as you)
sudo csb setup                                                    # 2. guided setup (re-run any time)
```

`sudo csb setup` asks only for the aliases to expose and a TOTP enrolment (QR code, then one code). Walkthrough: [docs/SETUP.md](docs/SETUP.md).

### Connect Claude

Individual plans (Claude Desktop: Customize > Connectors):

1. claude.ai/customize/connectors > **+ Add** > **Add custom connector**.
2. Name: any (e.g. `csb`). URL: `https://csb.example.com/mcp`.
3. Authentication: **Sign in now**. OAuth client: **Use Claude's published identity (Recommended)**.
4. Click **Connect**, enter the 6-digit code from your authenticator.

Team / Enterprise: the owner adds it at claude.ai/admin-settings/connectors > **Add** > **Custom** > **Web**; members then click **Connect**.

Cloud sessions: enable the connector for the session.

`csb connector instructions` prints these steps again.

## Daily use

```sh
csb on        # switch the bridge on (also after reboot)
csb off       # switch off: tunnel down, grants revoked
csb status    # state, tunnel, aliases, grants
csb panic     # off + stop executor + revoke everything; then `csb on` again after investigating
```

## Command reference

| Command | Purpose |
|---|---|
| `setup` | Guided install (asks aliases + TOTP only). `--check` = read-only checklist. `--migrate-only` = run legacy cleanup only |
| `migrate` | Same as `setup --migrate-only`: remove the old model (see MIGRATION.md) |
| `on` / `off` | Enable / disable the bridge (`on` asks nothing) |
| `status` | State, tunnel, aliases, grants |
| `panic` | Off, stop executor, revoke all grants, stop tunnel |
| `doctor` | Health checks (`--json`) |
| `logs` | Audit tail (`-n`, `--follow`) |
| `sessions` / `revoke` | List grants / revoke all or one |
| `auth totp reset` | New TOTP secret; revokes all grants. Re-enrol by scanning the QR code |
| `approve` / `deny` / `pending` | Only meaningful when `approval.mode != none` (default `none`) |
| `connector instructions` | Client setup steps |
| `serve` | Foreground server (used by the service unit) |

Run `csb <command> --help` for flags.

## Docs

- [docs/SETUP.md](docs/SETUP.md): setup wizard walkthrough, configuration, troubleshooting, alternative identity providers.
- [docs/SECURITY.md](docs/SECURITY.md): threat model, residual risks, revocation runbook.
- [docs/MIGRATION.md](docs/MIGRATION.md): moving from the old (gate/ticket/vault) model.
- [docs/STUDY-SIMPLE.md](docs/STUDY-SIMPLE.md): design rationale for the two-process simple model.
- [docs/APPLICATION-API.md](docs/APPLICATION-API.md): internal application-layer reference.
- [docs/cloudflare-api-scopes.md](docs/cloudflare-api-scopes.md): minimum Cloudflare API token scopes.

## Status

Tested. The merge gate is ruff and mypy (strict) plus unit, contract, architecture, regression, integration and end-to-end tests (including docker). Version is as declared in `pyproject.toml`.

## Development Note

The architecture, threat model, invariants, and security boundaries of this project were specified and directed through an AI-native, spec-driven workflow, verified continuously by strict typing (`mypy --strict`), architecture and agnostic guards, shellcheck, and automated unit, contract, integration, and end-to-end tests.

## License

[MIT](LICENSE)

