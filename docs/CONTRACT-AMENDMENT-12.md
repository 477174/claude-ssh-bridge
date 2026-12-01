# Contract Amendment 12 (setup wizard e2e findings)

Additive, signature-only in `ports.py` (frozen hash re-recorded). Found by the docker e2e (`docker/compose.setup.yml`).

| # | Change | File |
|---|---|---|
| a | `SetupHost.bridge_on()`: `csb on` without the unlock (the wizard already unlocked the vault). The connector step calls it: the MCP client reaches the bridge only through the tunnel, which starts only while ON, and `csb doctor` reads the vault only while ON. Adapter: control op `on`. | ports.py |
| b | `SecretVault.migrate_plaintext(paths, discard=())`: signature now matches the adapter and `secrets_admin.migrate` (legacy TOTP is discarded, not migrated). | ports.py |

Behaviour fixes without a port change: `--yes` on a terminal keeps asking passphrase/TOTP on the tty (`TtyPrompter(opts=)`); `install_ok` checks the pointer by content (config does not exist yet on a fresh host); the config step runs `csb config apply` as the service user; generated config pins an absolute `ssh.key_path` (root and daemon share one state dir); credentials moved into the vault count as present (`creds_present`, doctor `tunnel.credentials`).
