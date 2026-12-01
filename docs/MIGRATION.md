# Migration: old model to simple model

Applies to installs made with the gate/ticket/vault model (config `schema_version = 1`, `[vault]`, `[ticket]`, aliases with `target_gate`). Design: `docs/STUDY-SIMPLE.md` §8.

Entry points: `sudo csb setup` runs the migration first when old artefacts are found. `csb migrate` (= `sudo csb setup --migrate-only`) runs it alone. `--dry-run` prints every action and changes nothing. `--yes` skips the single confirmation.

End state: no csb files on any server; no csb key on any server; no csb-managed line in any server's `authorized_keys`. Your own `authorized_keys` lines are kept byte-for-byte.

## Detection

The migration reports what it finds:

- v1 config (`schema_version = 1`, `[vault]`, `[ticket]`, aliases with `target_gate`).
- Vault directory (`vault.json`, `*.enc`, or a partial vault from a failed first `csb on`).
- Plaintext bridge key (`ssh/id_ed25519*`).
- Ticket keys (`tickets/*.key`).
- ssh-agent sockets (`agent.sock`, runtime dir).
- Old TOTP seed and TOTP QR image (`totp.secret`, PNG).
- Tunnel credential in the root-owned config dir.

## What is removed on servers

Done for each old alias, through YOUR ssh access (`ssh <alias>`), in this order:

1. Back up `authorized_keys` to `authorized_keys.csb-migrate-bak.<timestamp>`.
2. Remove ONLY the csb-marked block(s) (the `csb-bridge@<host>` key line and its marker).
3. Remove `/usr/local/sbin/csb-gate`, `/etc/csb/gate.conf`, `/etc/csb/ticket.key`, `/var/lib/csb/nonces`.
4. Verify every non-csb line is identical to the original line list. On mismatch: restore the backup and report the alias as skipped.

If a server is unreachable, it is skipped and the manual commands are printed. Local cleanup still runs: the bridge key is gone, so stale lines on that server cannot be used.

Manual fallback on a server (only if the migration reports a skip): delete the csb-marked block or the `csb-bridge@<host>` line from the target user's `~/.ssh/authorized_keys`, then delete `/usr/local/sbin/csb-gate`, `/etc/csb/gate.conf`, `/etc/csb/ticket.key`, `/var/lib/csb/nonces`.

After this, the servers are untouched by csb. The new model never writes to a server.

## What is removed locally

- Vault artefacts, plaintext bridge key, ticket keys, agent sockets. Deleted with a secure unlink; `shred` is not relied on, so treat the old disk contents as possibly recoverable.
- Old TOTP seed and QR image. TOTP is ALWAYS re-enrolled: the old seed was exposed (on disk, in the old flow).
- Old tunnel credential copy in the root-owned config dir. A copy is placed in the service user's state dir (0600, owned by the service user) and the old one is removed.
- All connector grants are revoked (`GrantsRevoked`, reason `migration`).
- The browser OAuth database (`oauth.db`) is kept: tokens are stored hashed. Grants are revoked, so the connector must log in again.

Config: rewritten to schema 2 in the root-owned `/etc/csb/config.toml`. Alias names and `read_patterns` are kept; host details are dropped (the ssh config is now the source). The old file is kept as `config.toml.v1.bak`.

## Order and stops

1. Stop the bridge: daemon and tunnel stopped, grants revoked.
2. Server cleanup (per alias, as above).
3. Local deletion.
4. Config rewrite (schema 2).
5. Install executor units; continue the normal setup (aliases, TOTP, tunnel, connector).

The migration is idempotent: re-running it skips what is already clean. Each removed artefact is recorded as a `LegacyCleaned` audit event.

## After migrating

1. `sudo csb setup --check` (exit 0 when complete).
2. `csb doctor`.
3. Log in from the connector again (new TOTP code; the connector needs to reconnect).
4. `csb on` when you want the bridge running.

## Things that will not come back

- Passphrase, vault, and ssh-agent: removed. Nothing to unlock.
- `csb consent`, `csb unlock`, `csb key *`, `csb target *`, `csb secrets *`: removed.
- `csb approve` / `deny` / `pending`: kept, only used when `approval.mode` is not `none` (default `none`).
