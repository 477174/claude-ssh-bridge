# Contract/wiring requests from WP-D (no frozen file edited)

For WP-W (composition.py, not owned by D):
1. `Panic(...)` new optional kwargs: `destroy_credential=<CloudflaredController.destroy_credential>`, `destroy_tickets=lambda: minter.destroy()`, `stop_agent=agent.stop`, `lock_vault=vault.lock` (called with `"panic"`). Panic stops the tunnel itself via `TunnelController.stop`.
2. Control op `panic`: `app.panic.trigger(actor=..., keep_tunnel_credential=bool(a.get("keep_tunnel_credential")))`.
3. `_tunnel_cloudflare`: pass `credential_source=lambda: vault.get("tunnel_credential")` and `credentials_file=<vault.runtime_dir>/tunnel-credentials.json` (tmpfs) when the vault is wired.
4. `App.vault` attribute (SecretVault | None) — `csb tunnel rotate-credential` reads it via `getattr(app, "vault", None)`.
5. Doctor (WP-F): consume `adapters.tunnel_probe.version_problem(status.cloudflared_version, cfg.tunnel.min_version)` (WARN) and `credential_findings(credentials_file=..., running_as_root=...)` (WARN/FAIL/SKIP) through DoctorEnv callables built in composition.
6. State key `tunnel_credential_destroyed` (state.json) is set by Panic, cleared by `TunnelRotator`; `csb on` (cli/cmd_bridge.py) refuses while set.
7. Audit type `TunnelCredentialRotated` is free-form (no event class); no frozen change.
