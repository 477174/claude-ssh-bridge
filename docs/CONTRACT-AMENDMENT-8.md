# Contract Amendment 8 (H14: secrets at rest are useless without the owner)

Signature/type/config-only (no logic). Defaults keep all configs loadable. `test_events` stays red until WP-K (producers) and WP-F (audit consumers) land; frozen hashes re-recorded in this commit.

| # | Change | File |
|---|---|---|
| a | New `VaultCfg` (`dir`, `runtime_dir`, `scrypt_log2_n` 17, `min_passphrase_len` 12, `min_entropy_bits` 50, `unlock_max_failures` 5, `unlock_lockout_s` 60, `agent_bin`) as `Config.vault`. | config/schema.py |
| b | New Protocols `SecretVault`, `SshAgent`. | ports.py |
| c | `SshRequest.agent_sock: str\|None = None`. `TicketMinter.mint` doc: key from vault. | ports.py |
| d | Errors `BridgeLockedError` (27), `UnlockFailedError` (28), `WeakPassphraseError` (29). | errors.py |
| e | Events `BridgeUnlocked`, `BridgeLocked(reason)`, `UnlockFailed(attempt, locked_until, peer_uid)`; `ALL_EVENTS` extended. None carries passphrase/key material. | events.py |
| f | Frozen hashes re-recorded. | tests/architecture/frozen_hashes.json |
| g | `pyproject.toml`: explicit `cryptography>=42` (already in uv.lock 50.0.2 via `pyjwt[crypto]`; no new transitive code). | pyproject.toml |

## Normative

**Vault file layout** (`vault.dir`, dir 0700, files 0600, atomic write + fsync):
* `vault.json`: `{"v":1,"kdf":"scrypt","log2_n":17,"r":8,"p":1,"salt":hex16,"nonce":hex12,"wrapped_dek":hex}`; KEK = `hashlib.scrypt(passphrase NFKC utf-8, salt, n, r=8, p=1, dklen=32, maxmem=256MiB)`; `wrapped_dek` = AES-256-GCM(KEK, nonce, DEK32, AAD=`"csb-vault-v1"`+params). Params are read from the file (so cost can be raised later; `unlock` re-wraps when `log2_n` < configured).
* `<name>.enc`: `nonce12 || AESGCM(DEK, nonce, secret, AAD="csb-secret:"+name)` (fresh random nonce per write; AAD binds file to its name, blocking swap/rename).
* Names: `ssh_key`, `ticket/<alias>`, `totp`, `tunnel_credential`. Passphrase change rewraps DEK only.
* Primitives only from stdlib `hashlib.scrypt` and `cryptography.hazmat.primitives.ciphers.aead.AESGCM`. Nothing homemade.

**Unlock transport**: CLI reads passphrase via `getpass` from `/dev/tty` only (refuses non-TTY; no args/env/file/stdin). Sent as one JSON line over the existing control socket (0600, `SO_PEERCRED` uid must equal service uid), never logged, bytes zeroed best-effort after send. Server: rate limit (consecutive `unlock_max_failures` => lockout `unlock_lockout_s`·2^k, cap 3600 s; applies globally, in memory + audited via `UnlockFailed`), `scrypt` run off the event loop, same `UnlockFailedError` for every failure cause.

**Unlocked state**: server holds DEK/secrets in memory; `SshAgent.start(ssh_key, lifetime_s = idle_auto_off_minutes*60)` (socket `<runtime_dir>/agent.sock`, dir 0700, sock 0600; key piped to `ssh-add -` stdin, never on disk); `SshExecutor` uses `agent_sock` (`SSH_AUTH_SOCK`, `IdentitiesOnly=yes`, no `IdentityFile`). Tunnel credential written to `<runtime_dir>/tunnel-credentials.json` (tmpfs, 0600) only while ON.
**Lock** (`csb off`, idle auto-off, `csb panic`, service stop/SIGTERM, crash recovery on next start): `SshAgent.stop`, delete tmpfs credential, `SecretVault.lock(reason)`, publish `BridgeLocked`. Boot => LOCKED (nothing in memory; `serve` refuses tools with `BridgeLockedError`; `csb on` is the only unlock path).
**Status/UX**: `csb status` badge `LOCKED|ON|OFF|PANIC` (LOCKED = vault locked, no secrets in memory). `csb on` prints a boxed prompt: `Bridge is LOCKED. Enter unlock passphrase (input hidden, 3 tries):`; wrong => `✖ wrong passphrase (n/5)` + `next:` hint; lockout shows retry time. Doctor FAIL `vault_plaintext_secret` if `plaintext_leftovers()` non-empty, `vault_perms`, WARN `vault_kdf_weak`.
