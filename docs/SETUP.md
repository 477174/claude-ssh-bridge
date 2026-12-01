# Setup (simple model)

Fresh Linux or WSL2 machine. Placeholders: `csb.example.com`, `prod-db`, `web-1`, `example.com`, `<owner>`, `<connector>`, `<team>`.

Design: `docs/STUDY-SIMPLE.md`. Contract: `docs/CONTRACT-AMENDMENT-13.md`. Upgrading an existing install: `docs/MIGRATION.md`.

Platform notes:
- Linux: first-class.
- WSL2: needs `systemd=true` in `/etc/wsl.conf`. A `wsl --shutdown` or reboot leaves the bridge OFF until you run `csb on`.
- macOS and Windows native: not covered by this guide.

## Guided setup: `sudo csb setup`

```sh
uv tool install git+https://github.com/<owner>/claude-ssh-bridge   # 1. install (as you)
sudo csb setup                                                      # 2. guided setup (re-run any time)
sudo csb setup --check                                              #    read-only checklist; exit 0 only when everything is done
```

The wizard runs as root (it creates the service user, `/opt/csb`, the executor units and the daemon unit). It is idempotent: each step inspects the real host, skips what is done and resumes where an interrupted run stopped.

### What it asks

Only two things:

| # | Prompt | Notes / non-interactive form |
|---|---|---|
| 1 | `Aliases to expose to the bridge` + `numbers or names, comma-separated, 'none' for nothing [..]:` | Checklist of the `Host` entries of YOUR ssh config. `--aliases a,b` |
| 2 | A QR code, then `6-digit code from your authenticator (6 digits):` | Scan with your authenticator app, type the code it shows. TOTP needs a TTY unless already confirmed. |

If the owner's ssh cannot reach an alias without a prompt (unknown host key, passphrase-protected key with no agent), the alias probe reports the exact `ssh <alias>` command to run once by hand, then re-run `sudo csb setup`.

### What it does

Automatic, in order: legacy cleanup (only if old-model artefacts are found; see MIGRATION.md) → `preflight` → service user → `install` (`/opt/csb`) → `cloudflared` check/update → executor units + owner detection (`SUDO_USER`) → `config` (root-owned `/etc/csb/config.toml`, schema 2) → `tunnel` (reuse or create + DNS route) → credential copy into the service user's state dir → daemon unit → `totp` → alias probes through the executor (executor is switched ON temporarily, then restored) → `doctor` → `connector`.

### Connector step

The wizard prints the connector instructions (§ Connect Claude in README.md), then waits up to `first_grant_timeout_s` (default 600 s; Ctrl-C skips) for the first grant and reports success. There is no consent prompt.

### Flags

`sudo csb setup [--check] [--aliases a,b] [--hostname H] [--owner U] [--yes] [--migrate-only]`

* `--aliases`, `--hostname`, `--owner`: non-interactive values (`--owner` defaults to `SUDO_USER`).
* `--yes`: answers confirmations without a prompt. TOTP enrolment still needs a TTY unless already confirmed.
* `--migrate-only`: run legacy cleanup only (same as `csb migrate`).

### When a step stops

A failing step prints its cause and a `fix:` line, exits with the error's code (70 = blocked) and changes nothing after it. Fix, then re-run `sudo csb setup`.

| Step | Typical stop | Fix |
|---|---|---|
| `preflight` | not root / missing tool | `sudo csb setup`; install `systemd`, `ssh` |
| `install` | service user cannot run `/opt/csb/bin/csb` | `chmod -R a+rX /opt/csb` |
| `tunnel` | no tunnel and no cloudflared login | `sudo cloudflared tunnel login`, re-run |
| `executor` | executor socket/unit not active | `systemctl status csb-executor.socket`; re-run |
| `config` | v1 config found | `sudo csb migrate`, then re-run |
| `totp` | code rejected 3 times | `sudo csb setup --reconfigure totp` |
| `aliases` / probe | `ssh <alias>` fails as owner | run the printed `ssh <alias>` by hand (accept host key, unlock key via agent), re-run |
| `doctor` | a check fails | `csb doctor` |

## Daily use after setup

```sh
csb on         # bridge ON (no prompt)
csb status
csb off        # bridge OFF: tunnel down, grants revoked
```

Idle auto-off: `[bridge] idle_auto_off_minutes = 120` (0 disables). Revocation on off: `[bridge] revoke_on_off = true` (default).

## Manual setup

The wizard does all of this. Manual steps are for debugging only; they are not repeated here. Use `sudo csb setup --reconfigure <step>` instead.

## Troubleshooting

| Finding | Fix |
|---|---|
| `csb on`/`ssh_exec` returns `bridge_disabled` | expected while OFF; `csb on` |
| `executor_unavailable` | `systemctl status csb-executor.socket`; `journalctl -u csb-executor` |
| `alias_not_allowed` | alias not in the executor allowlist (`sudo csb setup --reconfigure aliases`) |
| `host_key_mismatch` | do not accept blindly; verify server, then fix `known_hosts` as owner |
| `ssh_error` with `BatchMode` / passphrase | load the key into your ssh agent, or set `executor.ssh_auth_sock` (doctor says so) |
| login page says "not enrolled" | `sudo csb setup --reconfigure totp` |
| login 429 (locked out) | wait for `Retry-After`, or `csb auth unlock` on the host |
| lost authenticator | `csb auth totp reset` (host shell; revokes all grants); re-scan |
| connector asks for login again after 30 days | expected (`session_max_age_days`) |
| v1 config / `run: sudo csb migrate` | see MIGRATION.md |
| WSL2 service not running | enable `systemd=true` in `/etc/wsl.conf`, `wsl --shutdown` |
| status shows OFF after reboot | expected. Run `csb on` |

Logs: `csb logs -n 50`. Full checks: `csb doctor --json`.
