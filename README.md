# claude-ssh-bridge (`csb`)

Let an MCP client, such as a Claude Code cloud session, run SSH commands on your own servers through your machine. Aliases come from your SSH config. Every command that is not on the read allowlist needs your approval. You turn the bridge on and off from the CLI.

- Transport: Cloudflare Tunnel (csb runs its own `cloudflared`) or bring-your-own reverse proxy.
- Identity: Cloudflare Access (owner email + MFA) or generic OIDC JWT.
- Targets: any SSH server. Gate is POSIX `sh`.
- Platforms: Linux, macOS, WSL2.

## Quickstart

```sh
CSB_OWNER=<owner> sh install.sh      # or: uv tool install git+https://github.com/<owner>/claude-ssh-bridge
csb init
csb alias add prod-db
csb key generate
csb target install prod-db --via prod-db
csb tunnel setup --no-api            # or --api-token-file (automated)
csb on
csb status
```

Then add the custom connector in claude.ai and set `ask` rules for `ssh_exec`.

## Docs

- [docs/SETUP.md](docs/SETUP.md): full step-by-step setup, Cloudflare, connector, approvals, troubleshooting.
- [docs/SECURITY.md](docs/SECURITY.md): threat model, controls, residual risks, revocation runbook.
- [docs/STUDY.md](docs/STUDY.md): design study and work breakdown.

## Status

Design phase. Interfaces may change until v1.
