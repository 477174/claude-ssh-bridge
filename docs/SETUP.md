# Setup

Fresh Linux, macOS, or WSL2 machine. Placeholders: `csb.example.com`, `prod-db`, `web-1`, `example.com`, `<owner>`, `<connector>`, `<AUD tag>`, `<team>`.

Default path: `auth.provider = "builtin"`. csb is its own OAuth 2.1 authorization server and checks a TOTP code from your authenticator app. You need no identity provider, no Cloudflare Access, and no Cloudflare API token. Only a tunnel to csb is required. Alternatives (Cloudflare Access, OIDC JWT) are in §14.

Platform notes:
- Linux and macOS: first-class.
- WSL2: supported. Needs `systemd=true` in `/etc/wsl.conf` for `csb service install`; otherwise run `csb serve` in foreground. A VM idle stop also stops the service. A `wsl --shutdown` or reboot leaves the bridge LOCKED until you run `csb on`.
- Windows native: unsupported. Use WSL2.

## Guided setup (recommended): `sudo csb setup`

One command does everything below ("Advanced" sections 1-9 are what it does for you). It runs as root (it creates the service user, `/opt/csb`, the systemd unit), asks only what it cannot guess, and is safe to re-run: every step first inspects the real host (no state file), skips what is done and resumes where an interrupted run stopped.

```sh
uv tool install git+https://github.com/<owner>/claude-ssh-bridge   # 1. install (as you)
sudo csb setup                                                      # 2. guided setup (re-run any time)
sudo csb setup --check                                              #    read-only checklist; exit 0 only when everything is done
```

Daily: `csb on` / `csb off` / `csb status`, `csb pending --watch` (live view: `a` approve, `d` deny, `n` next), `csb approve <id>`.

### What it asks (in this order)

| # | Prompt (exact text) | Notes / non-interactive form |
|---|---|---|
| 1 | `Aliases to expose to the bridge` + `numbers or names, comma-separated, 'none' for nothing [..]:` | Checklist of the Host entries of YOUR ssh config. Nothing preselected unless already configured. `--aliases a,b` |
| 2 | `Public hostname [csb-<you>.<zone>]:` | Enter accepts the proposal. `--hostname H` (required when nothing can be proposed) |
| 3 | `Pin match\|mismatch\|unknown host key of <alias> (<fingerprint>)?` `[y/N]` | Only when the key is not already in your known_hosts. Default No: check the fingerprint on the server first. `--yes` never pins. |
| 4 | `Choose the unlock passphrase:` then `Choose the unlock passphrase (again):` | First run (no vault). With an existing vault: `Unlock passphrase:` once. Typed on the terminal only: never an argument, variable, file or pipe, also with `--yes`. |
| 5 | A QR code, then `6-digit code from your authenticator (6 digits):` | Scan with your authenticator app, type the code it shows. Shown once. |
| 6 | `Install on <alias>?` `[Y/n]` per target (the plan is printed above it) | Needs your own root ssh access to the target (the e2e covers `User root` aliases: the gate reads a root-only ticket key). `--yes` accepts. |
| 7 | `Add the connector in Claude Desktop` (URL + steps), then `Waiting for the MCP client to connect (up to 300s, Ctrl-C skips) ...`, then `Approve <client> from <ip>?` `[y/N]` | Default No. Ctrl-C or `--skip-consent` skips: approve later with `csb pending` / `csb approve <id>`. `--consent-timeout S` |

Only if WSL's `/mnt/c` is writable from the service: `Change WSL automount (affects the whole distro)?` `[y/N]` (default No; `--allow-wsl-automount`).

### What it does for you

`preflight` (root, systemd, ssh) → `service_user` (`csb`, plain `useradd`) → `install` (`/opt/csb`, `/etc/csb/install.json`, `/etc/csb/config-path`) → `cloudflared` (verified by sha256, warns when offline) → `aliases` → `tunnel` (reuses an existing named tunnel, else creates one with your `cloudflared tunnel login`) → `hostkeys` → `config` (`/etc/csb/config.toml`, root:csb 0640, then `csb config apply` as the service user) → `creds` (tunnel credential into the service user's state, 0600; nothing under `/root`) → `dns` → `egress` (pins `from=` to the current public IP) → `unit` (hardened user unit, linger) → `daemon` (creates the vault as the service user, starts and unlocks it) → `keys` (bridge key + ticket keys, generated inside the unlocked daemon) → `harden` → `totp` → `targets` (gate installed over YOUR ssh access) → `aliastest` → `connector` (switches the bridge ON, prints the connector URL, waits for the consent) → `doctor`.

The bridge is ON when the wizard ends (the connector can only connect while it is on). `csb off` switches it off; after a reboot it stays LOCKED until `csb on`.

### Flags

`sudo csb setup [--check] [--reconfigure STEP]... [--yes] [--aliases a,b] [--hostname H] [--tunnel-name N] [--service-user csb] [--allow-wsl-automount] [--skip-consent] [--consent-timeout SECONDS]`

* `--yes` accepts install plans only. It never approves a consent, never pins a mismatching host key, never changes WSL automount, and still asks passphrase and TOTP code on the terminal. Without a terminal those two steps refuse.
* `--reconfigure STEP` forces a step (and re-verifies what depends on it), e.g. `--reconfigure totp` for a new QR.
* Not root: it prints `sudo csb setup <same arguments>` and exits 1. Ctrl-C exits 130; re-run to resume.

### When a step stops (fix hints)

A failing step prints its cause and a `fix:` line, exits with the error's code (70 = blocked) and changes nothing after it. Fix, then re-run `sudo csb setup`.

| Step | Typical stop | Fix |
|---|---|---|
| `preflight` | not root / missing tool | `sudo csb setup`; install `systemd`, `ssh` |
| `install` | the service user cannot run `/opt/csb/bin/csb` | `chmod -R a+rX /opt/csb` (python must live under `/opt/csb/python`: root's HOME is 0700) |
| `tunnel` | no tunnel and no cloudflared login | `sudo cloudflared tunnel login`, re-run |
| `hostkeys` | host key mismatch / unknown not trusted | verify the fingerprint on the server, re-run interactively |
| `egress` | cannot determine the public IP | check connectivity (`[bridge] egress_check_url`) |
| `harden` | cannot seal the audit log | needs root with CAP_LINUX_IMMUTABLE (not a restricted container) |
| `daemon` | daemon did not come up | `journalctl --user -u csb` as the service user |
| `totp` | code rejected 3 times | `sudo csb setup --reconfigure totp` |
| `targets` | install on `<alias>` failed | `csb target plan <alias>`; you need root ssh access to the target |
| `doctor` | a check fails | `csb doctor` |

Everything the wizard does can also be done by hand; that is the advanced path below.

---

# Advanced: manual setup (what the wizard does)

## 1. Prerequisites

- Python >= 3.12
- `uv` (https://docs.astral.sh/uv/getting-started/installation/)
- OpenSSH client (`ssh`)
- `cloudflared`, with an existing named tunnel or permission to create one, and a DNS name in a zone you control (default transport)
- An authenticator app that supports TOTP (RFC 6238), e.g. Google Authenticator, 1Password, Aegis
- Git access to the private repository (`git` + credentials for `github.com/<owner>/claude-ssh-bridge`)

## 2. Install

Option A, installer script:

```sh
CSB_OWNER=<owner> sh install.sh
```

`install.sh` checks python, uv, ssh (fatal) and cloudflared (warning), then runs `uv tool install git+https://github.com/<owner>/claude-ssh-bridge`.

Option B, direct (as the owner; with a separate service user run `sudo csb service install` afterwards: it installs csb under /opt/csb for that user):

```sh
uv tool install git+https://github.com/<owner>/claude-ssh-bridge
csb --version
```

## 3. Initialise

```sh
csb init
```

The wizard:
1. Asks for the public hostname, e.g. `csb.example.com` (no scheme, port or path).
2. Writes `~/.config/csb/config.toml` (mode 0640) with `[auth] provider = "builtin"`.
3. Asks you to choose the unlock passphrase (§3.0), creates state/audit dirs, encrypts the vault, and generates the bridge key (§5 can be run later).
4. Enrols TOTP (§3.1).

Non-interactive form (enrol afterwards, §3.1):

```sh
csb init --non-interactive --hostname csb.example.com --tunnel-name my-tunnel --import-aliases prod-db,web-1
csb auth totp enroll
```

Check:

```sh
csb config validate --strict
```

### 3.0 Unlock passphrase

- Chosen at `csb init`. Min 12 characters, estimated entropy >= 50 bits, NFKC-normalised. Weak passphrases are rejected (exit 29).
- Typed on a TTY only. Never accepted as argument, environment variable, file or pipe. Non-interactive init still needs a TTY for the passphrase.
- Required for every `csb on`. csb does not store it. Reboot, service restart or crash => LOCKED until `csb on`.
- Change: `csb secrets set-passphrase`.
- Lost passphrase: there is no recovery. `csb secrets reset` destroys the vault. Then re-provision the bridge key, ticket keys, TOTP and tunnel credential (§6, `csb tunnel rotate-credential`), and re-enrol.
- First `csb on` with no vault, on a TTY: explains the passphrase, prompts a new one twice, runs the same migration as `csb secrets encrypt`, unlocks with it (no second prompt), enables, and offers TOTP enrolment. Without a TTY or with `--json` it refuses (exit 27).
- Upgrading from plaintext secrets (explicit): `csb secrets encrypt` (prompts for a new passphrase twice; verifies, then removes plaintext). Add `--rotate` to also rotate the bridge key and ticket keys, because secure delete is not guaranteed on SSD, CoW, VHDX or backups.

### 3.1 TOTP enrolment (scan the QR code)

`csb init` and `csb auth totp enroll` print a QR code, an `otpauth://` URI and the base32 secret. They are shown **once**. Scan the QR code with your authenticator app (or enter the base32 secret manually). Then type the 6-digit code the app shows. csb asks for one code to confirm; enrolment is complete when it matches.

- Enrolment refuses to run if TOTP is already confirmed. Use `csb auth totp reset` (§3.2).
- While enrolment is unconfirmed, `csb auth totp show-uri` prints the URI again. After confirmation it exits 2.
- The secret file is `totp_secret_file` (default `~/.local/state/csb/totp.secret`, mode 0600).
- `csb serve` starts without enrolment, but the login page says "not enrolled" and `csb doctor` FAILs.

### 3.2 TOTP maintenance

| Command | Effect |
|---|---|
| `csb auth totp enroll` | First-time enrolment (refused once confirmed). |
| `csb auth totp show-uri` | Re-show the URI while unconfirmed only; exit 2 otherwise. |
| `csb auth totp reset --yes` | New secret, **revokes all sessions**, clears lockouts. Re-enrol by scanning the new QR code. Run it on the host shell. |
| `csb auth unlock` | Clear login lockouts (§3.3). |

Use `reset` when you lose the authenticator device (SECURITY.md, residual risks).

### 3.3 Tokens, sessions, lockout

- Access token: 1 hour. Refresh token: rotates on every use; reuse of an old refresh token revokes that grant.
- Session: absolute maximum 30 days per grant (`session_max_age_days`). After that the connector needs a new login (TOTP + consent).
- Login lockout: 5 failures per client or 10 global within 600 s triggers exponential lockout, 60 s up to 24 h. Locked attempts are refused before the code is checked. Existing sessions keep refreshing without TOTP.
- Clear a lockout with `csb auth unlock` (host shell). Otherwise it expires on its own.

Check:

```sh
csb config validate --strict
```

## 4. Aliases and host key pinning

Aliases come from your SSH config. csb never reads `~/.ssh/config` at runtime; it only imports at `alias add`.

```sh
csb alias add prod-db                 # ssh -G + keyscan; shows SHA256 fingerprint
csb alias add web-1 --host web.example.com --user deploy --egress-cidr 198.51.100.7/32
csb alias list
```

At `alias add` you must confirm the host key fingerprint interactively (or pass `--yes-fingerprint SHA256:...` after checking it out of band). The fingerprint and the full host key (`host_key`) are pinned in config; the known_hosts file is generated from `host_key` and is part of drift detection. Verify it matches the server (`ssh-keygen -lf` on the server's `/etc/ssh/ssh_host_ed25519_key.pub`). If the host key changed legitimately, verify it out of band, then run `csb target refresh-source <alias>`. Do not accept a changed key blindly.

Set `egress_cidrs` to your machine's public egress IP (`/32`). It becomes `from=` in the target's authorized_keys. `from=` is required: an alias with empty `egress_cidrs` is refused unless you set `allow_any_source = true` on it (then the key has no `from=` and csb warns). csb determines its public egress IP with an https GET to `[bridge] egress_check_url` (default `https://api.ipify.org`, a neutral public "what is my IP" service; replace it with your own endpoint if you prefer). Each alias is checked at call time against its `egress_cidrs`; mismatch, or an IP that cannot be determined (fail closed), refuses that alias (`egress_mismatch`, reason `mismatch`/`unknown`). `egress_check_url = ""` disables the check and is only valid if EVERY alias has `allow_any_source = true`.

## 5. Bridge key

```sh
csb key generate          # ed25519, 0600, service-owned
csb key show-pub
```

The private key is encrypted at rest in the vault (H14). While ON it is held only in a private `ssh-agent` on a tmpfs socket, never on disk.

Rotate later with `csb key rotate` (see SECURITY.md runbook).

## 6. Install the gate on each target

> Order: `csb target install` needs the UNLOCKED daemon (it mints the ticket key through the running bridge). Do §7 and §8 (`csb on`) first, then come back here.

Per alias:

```sh
csb target install prod-db --via prod-db --dry-run   # review diff and commands
csb target install prod-db --via prod-db             # confirm prompt
csb alias test prod-db                               # expect: csb-gate ok
```

- `--via` uses your existing access to the server. csb does not get new credentials.
- Installs `/usr/local/sbin/csb-gate` (root 0755), `gate.conf` (`/etc/csb/gate.conf`; always written — the gate refuses to run without it), `/etc/csb/ticket.key` (root 0600, per-alias ticket secret), and one restricted `authorized_keys` line:
  `from="<egress>",restrict,command="/usr/local/sbin/csb-gate" ssh-ed25519 AAAA… csb-bridge@<host>`
- `gate.conf` is written with `mode=enforce`: your `deny_patterns` are ALWAYS enforced on the target (defence in depth: even if local approval were bypassed); read patterns are informational. Use a least-privilege target user (create it yourself; csb does not create target users).
- **Gate v2 (tickets):** each command must carry a ticket minted by the bridge after approval. A ticket is MAC'd, single-use, valid <= 60 s and bound to alias, host key and exact argv. The bridge keeps its copy of the key as `state/tickets/<alias>.key`. The v1 gate is refused as soon as v2 is installed.
- **Upgrade order:** run `csb target install <alias> --via <alias>` for EVERY alias BEFORE restarting the upgraded bridge. Doctor reports `gate_version != 2` as FAIL until then.
- Idempotent: marker block; re-running updates in place. `csb target uninstall prod-db` reverses it.
- **With a separate service user (run as root, `csb target install|uninstall|rotate-ticket-key|status|plan|prune-backups` stay in the root process):** the ssh push uses root's own ssh config for `--via`; the ticket key is created by the running, UNLOCKED daemon (control socket, root peer only: `ticket_key_new`), pushed to the target first, and only then stored in the vault (`ticket_key_commit`; a failed push sends `ticket_key_abort`). Locked or not running: `bridge is locked: run `csb on` first`. Root creates nothing under the csb state.
- Check: `csb target status prod-db`.
- Installer backups are named `<file>.csb-bak.<UTC ts>`. Clean them up: `csb target prune-backups prod-db [--keep 1] [--dry-run] [--via]` (lists first, plan + confirm).
- Rotate the ticket key: `csb target rotate-ticket-key prod-db` (target first, then local; a failed push keeps the old working pair).

## 7. Tunnel

csb runs its own `cloudflared` with a local ingress file (`$state/cloudflared.yml`). `csb off` removes the hostname from ingress. The tunnel only carries traffic; it does not authenticate anyone. Authentication is done by csb (§9).

Requirements: HTTPS on port 443 for `https://<hostname>`. Claude connects from Anthropic's servers, so an IP allowlist at the edge cannot be used.

### 7.1 Reuse a named tunnel

Reuse an existing named tunnel (or create one once with `cloudflared tunnel create my-tunnel`). Put the tunnel name (`--tunnel-name`) and credentials path in config.

The tunnel credential JSON is encrypted at rest in the vault. It is decrypted to a tmpfs file only while ON and unlinked at off, panic, idle and stop. To rotate it: `csb tunnel rotate-credential [--method api|cert|auto]`. `auto` uses the API token in `tunnel.api_token_file` (scope Tunnel:Edit), else `~/.cloudflared/cert.pem` (`--cert` to override). Run it as root if the config belongs to the service user. `csb on` refuses while the post-panic flag is set.

### 7.2 DNS route

```sh
cloudflared tunnel route dns my-tunnel csb.example.com
```

Run once per hostname. No Cloudflare API token and no dashboard step is needed.

### 7.3 Verify

```sh
csb tunnel status
```

Next: `csb on` (§8), then install the gate on each target (§6).

## 8. Start

```sh
csb on          # prompts for the unlock passphrase on the TTY
csb status      # Bridge: LOCKED -> UNLOCKED
```

- `csb on` prompts for the passphrase on the TTY only. Wrong passphrase: the same error for every cause. 5 consecutive failures lock the prompt for 60 s, doubling up to 1 h. Each failure is audited as `UnlockFailed`.
- A reboot, service restart or crash leaves the bridge LOCKED. Nothing resumes until you run `csb on` yourself. Remote start is impossible by design.
- `csb off`, idle auto-off, `csb panic` and service stop lock it again: agent killed, decrypted tunnel credential removed.

`csb status` shows tunnel, server, public reachability (an unauthenticated request must NOT get 200 from csb; it gets 401 with a `WWW-Authenticate` challenge), recent calls, pending approvals, pending consents, audit head, and drift.

## 9. Add the connector in Claude Desktop

1. Open Claude Desktop → Settings → Connectors → **Add custom connector**.
2. URL: `https://csb.example.com/mcp`. If asked for OAuth client details, choose **Use Claude's published identity** (recommended). No client ID or secret is needed.
3. Claude opens the csb login page in your browser. Enter the 6-digit code from your authenticator app and submit.
4. If this is a new grant, the page shows a consent code (e.g. `K7QM-2XPD`) and waits. On the host run:
   ```sh
   csb consent K7QM-2XPD
   ```
   The page then continues and returns you to Claude. `csb consent` without a code lists pending requests.
5. Connector shows as connected. Name it, e.g. `csb`. Tool names become `mcp__<connector>__ssh_exec` etc.

Print client steps: `csb connector instructions --client claude`.

Note: `csb init` prints the same steps. `csb consent` needs csb running (§8).

### 9.1 Sessions, consent, revocation

| Command | Effect |
|---|---|
| `csb sessions` | Grants (short id, client name, created, expires, last used) and pending consents. `--json` for scripts. |
| `csb consent` | List pending consent requests (client, redirect host, age, code). |
| `csb consent <code>` | Approve one pending grant (case-insensitive; dash optional). Exit 18 if unknown. |
| `csb revoke <client_id\|grant_id\|prefix\|all>` | Revoke matching grants. Exit 19 if none. |

- Every new grant needs TOTP on the page plus `csb consent <code>` on the host. Refresh needs neither until the 30-day maximum.
- `csb sessions` and `csb revoke` work when csb is down (they act on the state database directly). `csb consent` needs csb running.
- `csb off` keeps grants unless `revoke_grants_on_off = true`. `csb panic` always revokes all grants.

## 10. Client-side ask rules

In the project's `.claude/settings.json` (replace `<connector>` with the connector name, e.g. `csb`):

```json
{
  "permissions": {
    "ask": ["mcp__<connector>__ssh_exec"],
    "allow": ["mcp__<connector>__ssh_read", "mcp__<connector>__ssh_list_aliases"]
  }
}
```

`ssh_exec` always prompts. This is a second layer; csb approvals still apply server-side.

## 11. Daily operations

| Command | Effect |
|---|---|
| `csb on` | enable (server + ingress) |
| `csb off` | disable: ingress cut, server stopped |
| `csb on --clear-panic` | resume after `csb panic` |
| `csb status` | state, reachability, pending, audit head |
| `csb sessions` | connector sessions and pending consents |
| `csb panic --yes` | off, lock vault, revoke all grants, destroy local ticket keys (no minting possible), delete csb's tunnel credential copy, print rotation steps (see SECURITY.md). `--keep-tunnel-credential` skips the deletion (drills only). |
| `csb secrets reset` | destroy vault after lost passphrase (§3.0); then re-provision |
| `csb tunnel rotate-credential` | new tunnel credential; required before `csb on` after panic |
| `csb target prune-backups <alias>` | remove old `*.csb-bak.*` installer backups (§6) |

### 11.1 Persistent service

```sh
csb service install --create-user   # asks to create the local service user (Linux: sudo -n useradd --system; macOS: sysadminctl); declined => degraded same-user mode with a warning
csb service status
csb service uninstall
```

Supervisors: `systemd_user` (default on Linux), `launchd` (macOS), `foreground` (`csb serve`).

With a separate service user, `csb init` tells you to start the service and then run `csb auth totp enroll`; the server process generates and owns the secret file.

### 11.3 Root and harden

`csb` is the only entry point (there is no `csbu`; remove any hand-written wrapper). As root it works without `--config`: it finds the config through `/etc/csb/config-path` and the service-user-runnable csb through `/etc/csb/install.json` (`{"exe": "/opt/csb/bin/csb"}`); both are root-owned and written by `sudo csb service install`, which also installs csb under `/opt/csb` (root-owned, world-readable, because root's own tool lives under `/root`, mode 0700, which the service user cannot enter). Root commands are re-executed as the service user through `setpriv`, so csb never creates files under `/root`; the root guard refuses to build the app or write state there.

Run in-process as root (they only touch root-owned things): `service install|harden`, `config set|edit`, `doctor` (runs the service-user checks delegated and merges the root-only checks). Everything else, including `secrets encrypt`, is delegated.

Config ownership model: `config.toml` is `root:<service group> 0640`. Root edits it (`csb config set|edit`, ownership and mode preserved); the service user only reads it and refuses a config it owns itself.

```sh
sudo csb service harden --check     # read-only report
sudo csb service harden             # plan, then confirm
```

`harden` (root only, idempotent) applies: unit hardening (`InaccessiblePaths` on `/mnt`, `/media` and WSL paths, syscall filter, `MemoryDenyWriteExecute`, memory and task limits); WSL snippet in `/etc/wsl.conf` (`[automount] options="metadata,umask=077,fmask=177"`, `[interop] enabled=false`, `appendWindowsPath=false`; needs `wsl --shutdown`, written only after confirm); append-only flag on audit segments, plus a root-owned unit that seals new segments. Doctor (root) then checks that `/mnt/c` is not writable by the service user.

### 11.4 Owner command list after a fresh install (service user `csb`, as root)

```sh
csb service install --no-start   # installs csb under /opt/csb, writes /etc/csb/install.json + config-path, unit as the service user
csb on                                # first run: sets the vault passphrase (plaintext secrets migrated; an old plaintext TOTP is DISCARDED, treat as exposed), unlocks, starts, offers TOTP enrolment (QR, confirm with a code)
csb auth totp enroll                  # only if you declined the offer
csb target install <alias> --via <alias>   # per alias, needs the unlocked bridge (`csb on`)
csb alias test <alias>                # expect: csb-gate ok
csb doctor
```

### 11.2 Idle auto-off

Config: `[bridge] idle_auto_off_minutes = 120` (default; `0` disables). After that many minutes without an MCP tool call the bridge turns itself off (same as `csb off`). Re-enable with `csb on`.

## 12. Approvals

`ssh_exec` needs approval. Approval happens only in your terminal: `csb approve <id>`. `approval.channels` (default `["elicitation", "cli"]`) controls where a request is shown. Only channels in `approval.grant_channels` (default `["cli"]`) can approve.
- `elicitation` card in the client: informational only. It shows the exact command, the id and `Approve on the host: csb approve <id>`. Accept does nothing. Deny works from any channel.
- `allow_inline_approval = true` on the alias, plus `"elicitation"` in `grant_channels`, lets the card approve. **Risk:** anyone holding a stolen connector bearer token can then approve their own commands from the client. Leave it off unless you accept that.
- `ntfy` / `telegram` / `webhook`: notification only, never approve.
- Budget: 3 denials or timeouts within 10 min => new requests from that caller are refused (`rate_limited`) for 5 min.

Terminal:

```sh
csb pending                    # id, alias, exact argv, code, expiry
csb approve <id-prefix>        # unique prefix, >= 6 chars
csb deny <id-prefix>
csb pending --wait             # block until a request arrives
```

Check the alias and exact argv before approving. Approval expires after `approval.ttl_s` (default 120 s) and is one-time. Re-running the same command needs a new approval.

ntfy setup: put the topic (unguessable, treat as secret) in `~/.config/csb/ntfy_topic` (0600) and set `approval.ntfy.topic_file`.

## 13. Troubleshooting

Start with:

```sh
csb doctor
csb doctor --json
```

`PASS|WARN|FAIL` per check with remediation. Common findings:

| Finding | Fix |
|---|---|
| config perms too open | `chmod 0640 ~/.config/csb/config.toml`; not group-writable by service user |
| config drift | `csb config apply`, then `csb config validate --strict` |
| tunnel agent missing | install `cloudflared`, re-run `csb tunnel status` |
| unauthenticated request reached csb | `csb off` immediately; check the tunnel ingress and hostname |
| TOTP not enrolled | `csb auth totp enroll` (host shell) |
| login page says "not enrolled" | same as above; then `csb status` |
| login returns 429 (locked out) | wait for `Retry-After`, or `csb auth unlock` on the host; see §3.3 |
| connector waits on consent | `csb consent` to list, then `csb consent <code>` |
| lost authenticator device | `csb auth totp reset --yes` on the host (revokes all sessions); re-scan (§3.2) |
| connector reconnect asks for login after 30 days | expected (`session_max_age_days`); log in and approve consent again |
| host key mismatch | do not accept blindly; verify server, then `csb alias remove` + `alias add` |
| `from=` mismatch | egress IP changed; update `egress_cidrs` + `csb target install` |
| `alias test` fails | check gate installed (`csb target status`), key line present, `from=` matches |
| audit chain broken | `csb audit verify` exit 50; treat as incident (SECURITY.md) |
| WSL2 service not running | enable `systemd=true` in `/etc/wsl.conf`, `wsl --shutdown`, or use `csb serve` |
| status shows LOCKED after reboot | expected. Run `csb on` and enter the passphrase |
| `unlock_failed` / prompt locked | retry after the lockout (60 s, doubling). Forgotten passphrase: `csb secrets reset` (§3.0) |
| `csb on` refused: tunnel credential destroyed | `csb tunnel rotate-credential` (after panic) |
| `gate_version != 2`, or alias test exit 126 | `csb target install <alias> --via <alias>` for each alias, then restart the bridge |
| tickets refused, doctor clock FAIL | fix NTP on target/WSL; doctor shows per-alias skew |
| `host_key_mismatch` | verify out of band, then `csb target refresh-source <alias>` |
| `vault_plaintext_secret` (FAIL) | `csb secrets encrypt` (add `--rotate` if old copies may exist) |
| doctor WARN: `/mnt/c` writable or unit not hardened | `sudo csb service harden` |
| old `*.csb-bak.*` backups piling up | `csb target prune-backups <alias> --dry-run`, then without `--dry-run` |

Logs: `csb logs -n 50`, `csb logs --follow --type CommandRejected`.

## 14. Alternative: external identity provider

Optional. Use only if you already run an identity provider and do not want csb's own login. `auth.provider` is then `cloudflare_access` or `oidc_jwt`. Builtin is the default and needs none of this.

### 14.1 Cloudflare Access

Zero Trust → Access → Applications → Self-hosted:
- Hostname: `csb.example.com`
- Policy: **Allow**, include only your own email (owner identity). No groups, no "Everyone".
- Require MFA in the policy.
- Enable Managed OAuth for the app. Redirect URI: `https://claude.ai/api/mcp/auth_callback`
- Optional: add the app to an MCP server portal for a portal URL.
- Copy the application **AUD tag** and team domain (`<team>.cloudflareaccess.com`) into `config.toml` (`auth.audience`, `auth.team_domain`).

Non-interactive:

```sh
csb init --non-interactive --auth-provider cloudflare_access \
  --team-domain <team>.cloudflareaccess.com --audience "<AUD tag>" \
  --email you@example.com --tunnel-provider cloudflare \
  --hostname csb.example.com --tunnel-name my-tunnel --import-aliases prod-db,web-1
```

Automated alternative (needs a scoped API token: Access Apps & Policies Edit, Tunnel Edit, DNS Edit). Store it in a 0600 file, then:

```sh
csb tunnel setup --api-token-file ~/.config/csb/cf_api_token
```

This automates DNS route, Access app + policy (owner emails + MFA), Managed OAuth, portal, and redirect URI. The token is used by the CLI only, never by the server process. Without a token, use `csb tunnel setup --no-api` (prints the steps above). `csb tunnel setup` skips Access provisioning when `auth.provider = "builtin"`.

Connector: `https://csb.example.com/mcp` and complete the Cloudflare Access login + MFA when claude.ai asks.

Do not put Cloudflare Access in front of builtin; that combination is unsupported.

### 14.2 OIDC JWT

Set `auth.provider = "oidc_jwt"` with the issuer, audience and allowed identities in config. csb verifies the JWT on every request (SECURITY.md, T2).
