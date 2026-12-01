# claude-ssh-bridge (`csb`)

Let an MCP client, such as a Claude Code cloud session, run SSH commands on your own servers through your machine. Aliases come from your SSH config. Every command that is not on the read allowlist needs your approval. You turn the bridge on and off from the CLI.

- Transport: Cloudflare Tunnel (csb runs its own `cloudflared`) or bring-your-own reverse proxy.
- Identity: built-in OAuth 2.1 authorization server with TOTP (default, no IdP or API token needed). Alternatives: Cloudflare Access or generic OIDC JWT.
- Targets: any SSH server. Gate is POSIX `sh`.
- Platforms: Linux, macOS, WSL2.

## Quickstart

```sh
CSB_OWNER=<owner> sh install.sh      # or: uv tool install git+https://github.com/<owner>/claude-ssh-bridge
csb init                             # choose unlock passphrase; scan the QR code with an authenticator app
csb alias add prod-db
csb key generate
csb target install prod-db --via prod-db
cloudflared tunnel route dns my-tunnel csb.example.com   # reuse an existing named tunnel
csb on                               # asks for the unlock passphrase (after every reboot too)
csb status
```

Then in Claude Desktop: Settings → Connectors → Add custom connector `https://csb.example.com/mcp`, enter the 6-digit code, and run `csb consent <code>` on the host for a new grant. Set `ask` rules for `ssh_exec`.

Approvals are given only in your terminal: `csb approve <id>`. The inline card in the client is informational.

Secrets are encrypted at rest and the bridge starts LOCKED after a reboot; `csb on` unlocks it. `csb panic` locks and revokes everything. Recovery steps: [docs/SECURITY.md](docs/SECURITY.md).

Sessions: `csb sessions`, `csb revoke <id|all>`, `csb auth totp reset` (lost device).

## Docs

- [docs/SETUP.md](docs/SETUP.md): full step-by-step setup, TOTP, tunnel, connector, approvals, troubleshooting, alternative identity providers.
- [docs/SECURITY.md](docs/SECURITY.md): threat model, controls, residual risks, revocation runbook.
- [docs/STUDY.md](docs/STUDY.md): design study and work breakdown.

## Status

Design phase. Interfaces may change until v1.
