# WP-K wiring (for W)
- `FileSecretVault(cfg.vault, clock, vault_dir=expand(cfg.vault.dir), plaintext_paths={"ssh_key": cfg.ssh.key_path, "totp": <totp path>, "tunnel_credential": <cred json>, "ticket/<alias>": <ticket key path>...}, emit=...)`
- runtime_dir = cfg.vault.runtime_dir or `$XDG_RUNTIME_DIR/csb`; `OpenSshAgent(runtime_dir, agent_bin=cfg.vault.agent_bin)`.
- `UnlockService(vault, agent, bus, clock, cfg.vault, idle_minutes=cfg.bridge.idle_auto_off_minutes, lock_hooks=[delete <runtime_dir>/tunnel-credentials.json])`; call `.recover()` at service start; `.lock(reason)` on off/idle/panic/stop.
- Control socket ops: `{**approval_ops(ch), **unlock_ops(unlock_service)}`; CLI `csb on` -> `passphrase.prompt_unlock()` -> `unlock_request(sock, pw)`.
- App fields for cmd_secrets: `vault`, `passphrase` (the passphrase module), `plaintext_secret_paths`. Register `cmd_secrets.register`.
- Doctor extra: `build_vault_probe(vault, cfg.vault.scrypt_log2_n)` (returns (name,status,detail) tuples).
