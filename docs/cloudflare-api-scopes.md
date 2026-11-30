# Cloudflare API token scopes (optional, CLI-only)

Create an **account-scoped** API token with only:

| Permission | Why |
|---|---|
| Account → Access: Apps and Policies → Edit | Access app, owner-only policy, Managed OAuth (`oauth_configuration`), MCP portal |
| Account → Access: Organizations, Identity Providers, and Groups → Read | read team (`auth_domain`) |

Store the token in a 0600 file referenced by `tunnel.api_token_file`. The server process never reads it.
`csb tunnel setup` is dry-run by default and prints intended changes; pass the apply flag to write.
Tunnel/DNS provisioning is done by `cloudflared` (named tunnel credentials file), not this token.

Endpoints used: see the module docstring of `src/csb/adapters/cf_api.py`.
