# Security (simple model)

Design and rationale: `docs/STUDY-SIMPLE.md` §1–§2. Placeholders only: `prod-db`, `web-1`, `example.com`.

## Model in one paragraph

Targets are never touched. csb runs commands through the OWNER's own ssh access (`~/.ssh/config`, keys, agent, `known_hosts`), exactly as `ssh <alias> <cmd>`. The daemon (`csb serve`, service user, sandboxed) has no ssh keys and no agent. It reaches the owner's ssh only through `csb-executor`, which runs as the owner, listens only on a unix socket, and checks the caller's uid (`SO_PEERCRED`). The executor's allowlist and config are root-owned; the daemon cannot change them. The executor does nothing while OFF.

```
Internet -> cloudflared -> csb serve (service user; no keys, no /mnt, no root, no other homes)
                               | /run/csb/executor.sock (0660, SO_PEERCRED)
                               v
                     csb-executor (owner; OFF unless `csb on`)
                               | ssh -- <alias> <quoted argv>   (BatchMode, StrictHostKeyChecking=yes)
                               v
                            owner's servers
```

## Threat model

| Actor | Can | Cannot / mitigation |
|---|---|---|
| Unauthenticated internet | reach the login page and OAuth endpoints, discovery | everything else: 401 on every unauthenticated request; Host check; login lockout; rate caps |
| Authenticated Claude client (TOTP + OAuth) | `ssh_read` / `ssh_exec` on EXPOSED aliases, i.e. the owner's own ssh access to those hosts | other aliases (executor allowlist); anything while OFF; beyond session max (30 days) or idle timeout. `csb off` / `csb panic` revoke grants |
| RCE in `csb serve` | ask the executor for exposed aliases WHILE ON; read the service state dir (TOTP seed, tunnel credential, hashed tokens) | no ssh key or agent; cannot read `~owner/.ssh`; cannot edit allowlist or config (root-owned); cannot set ON (peer-cred: only owner uid and root may turn it on); no `/mnt`, no other homes, no root, no new privileges |
| Copied state-dir files (TOTP seed, tunnel credential) | forge logins; use the tunnel | Accepted by the owner: a host compromise of this kind already exposes the owner's own ssh key. Tokens are stored hashed. Mitigation: `csb auth totp reset`, `csb panic`, rotate the tunnel credential |
| Executor attack surface | unix socket only; framed JSON; peer check before reading; strict validation | no shell (argv + `shlex.quote`); BatchMode; StrictHostKeyChecking=yes; no forwarding; no PermitLocalCommand; timeouts; output caps; process-group kill; concurrency cap; root-owned config (refuses to serve otherwise); audit of every exec (no output recorded); fail closed on OFF or corrupt state; systemd `NoNewPrivileges`, `ProtectSystem=strict`, empty capability set |

## Controls

| Control | What it does |
|---|---|
| OFF by default | Executor refuses `exec`/`probe` until `csb on` (run by owner or root). Reboot leaves it OFF. |
| Peer-cred gate | Daemon uid may exec/probe/status and turn OFF only. Owner uid and root may also turn ON. Everyone else is refused before the request is read. |
| Root-owned allowlist | Alias allowlist and executor settings live in `/etc/csb/config.toml` (root:csb 0640 per wizard; executor refuses unless owned by uid 0 and not group/other-writable). The daemon can read it, not write it. |
| Alias name and argv validation | Alias must be in the allowlist and match `[A-Za-z0-9_][A-Za-z0-9._-]{0,63}`. argv: 1–256 items, no NUL, bounded sizes. |
| No shell | `ssh -- <alias> <remote>`; remote built from `shlex.quote` per argv item. `shell=False`. |
| Host keys | Owner's own `known_hosts`. Unknown or changed key fails (`host_key_mismatch`); never auto-accepted. |
| Limits | Timeout and output cap clamp to config maxima; `killpg` on timeout or cap breach; `max_concurrent`. |
| Audit | Hash-chained audit of every exec and every denied request, with peer uid, alias, argv, exit status, duration, byte count. Never stdout or stderr. |
| Login | TOTP (RFC 6238, monotonic step claim), PKCE S256, exact redirect `https://claude.ai/api/mcp/auth_callback`, lockout 60 s to 24 h, CSRF token on login, hashed tokens, 1 h access tokens, refresh rotation with reuse detection, 30-day session cap. |
| Revocation | `csb off` (revokes grants iff `bridge.revoke_on_off = true`, default true), idle auto-off (default 120 min), `csb panic` (executor off, executor units stopped, grants revoked, tunnel stopped). `csb auth totp reset` revokes all. |

## Residual risks

| Risk | Why it remains | What reduces it |
|---|---|---|
| Anything running as the owner (or root) | It already has the owner's ssh access. It can talk to the executor and turn it ON. | Keep your account and root free of untrusted code. Use `csb off` when idle. |
| Authenticated client abuses exposed aliases while ON | Exposed aliases are, by design, the owner's own access. No per-command approval exists (`approval.mode = none`). | Expose only the aliases you need (`sudo csb setup --reconfigure aliases`). Use `approval.mode = writes` or `all` if you want a human gate, via `csb approve`. Keep the bridge OFF when not in use. |
| Connector grant from a Claude client you did not start | Claude uses one published client identity. TOTP alone authorizes; there is no per-grant prompt. | Keep the TOTP device locked. Review `csb sessions`. `csb revoke all`. |
| Authenticator device lost or stolen | A valid TOTP code starts a login. | `csb auth totp reset` (host shell; revokes all grants). Keep the phone locked. |
| RCE in the daemon while ON | It can run commands on exposed aliases for as long as the bridge is ON, and can read the state dir. | Keep the bridge OFF when idle; idle auto-off; keep the daemon patched; `csb panic` on suspicion. |
| Copied state-dir files | TOTP seed and tunnel credential grant login and tunnel access. | Owner accepted this threat (see table above). `csb auth totp reset`; re-create the tunnel credential. |
| Passphrase-protected owner ssh keys | The executor runs non-interactively (BatchMode). Keys with a passphrase need an agent. | Load the key into your ssh agent, or set `executor.ssh_auth_sock`. Doctor reports `ssh_error` and the fix. |
| Host key rotation on a server | A pinned key mismatch blocks the alias (by design). | Verify out of band; fix your `known_hosts`. |
| Exposed alias is root (or has broad rights) | Commands run with the owner's rights on that host. | Use a least-privilege ssh config for exposed aliases; do not expose aliases you would not run commands on yourself. |
| Local machine compromise | The owner's keys and agent are reachable by anything running as the owner. | Full-disk encryption; OS updates; no root shells on the bridge host. |
| WSL / Windows administrator | Can read the WSL2 VM and its files. | Keep the bridge OFF when the Windows host is not trusted. |
| Audit is local | Hash chain detects edits, not deletion by root. | Ship logs off-host if you need that guarantee. |

## Revocation runbook

Do steps in order when compromise is suspected.

1. **Stop everything now**
   ```sh
   csb panic
   ```
   Executor OFF, executor units stopped, all grants revoked, tunnel stopped.

2. **Revoke grants and connector**
   ```sh
   csb sessions
   csb revoke all
   ```
   In Claude, remove the custom connector (claude.ai/customize/connectors, or the admin connector list for Team/Enterprise).

3. **Lock the login**
   ```sh
   csb auth totp reset      # new secret; revokes all grants; re-scan QR
   ```

4. **Check the audit trail**
   ```sh
   csb logs -n 200
   ```
   Preserve the audit file before cleanup. Review `exec` entries for the incident window.

5. **Rotate ssh credentials** of the owner account on the affected servers (the bridge uses them). Rotate the tunnel credential in Cloudflare if the state dir may have been copied.

6. **Resume** only after steps 1–5 are done and `csb doctor` passes:
   ```sh
   csb on
   ```

## Operator checklist

- TOTP enrolled; secret file in the service state dir, 0600 service-owned.
- Only the aliases you need are exposed.
- Bridge OFF when not in use (`csb off`; idle auto-off on).
- `csb doctor` clean before relying on the bridge.
- Tunnel hostname is yours; no Cloudflare Access in front of builtin (unsupported combination).
