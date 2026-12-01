> Superseded by STUDY-SIMPLE.md for: the wizard's prompts and steps (§5: only aliases + TOTP), target installer, vault/passphrase, consent wait.

# STUDY: `csb setup` guided wizard

Base: main e77f99b + `feat/on-first-run` (first `csb on` creates the vault; branch was not on the remote when this was written -> §11). Pain points come from the real WSL install log.

## 1. Goal / UX
`sudo csb setup` does everything; asks ONLY what cannot be guessed (6 questions). Daily commands stay `csb on|off|status|approve|deny|pending`.

| # | Question | Default / why | Non-interactive |
|---|---|---|---|
| 1 | Unlock passphrase x2 (/dev/tty) | none; encrypts the vault | refuse w/o TTY unless vault exists; never flag/env |
| 2 | Scan QR + 6-digit code | none; proves the authenticator works | refuse w/o TTY (unless TOTP already confirmed) |
| 3 | Aliases to expose (checklist from `ssh -G`/resolver) | none preselected unless already in config | `--aliases a,b` |
| 4 | Per target: install plan, `Install on <alias>? [Y/n]` | Y | `--yes` |
| 5 | Public hostname | proposed `csb-<user>.<zone>`; Enter accepts | `--hostname X` (else the proposal under `--yes`; refuse if none) |
| 6 | Consent: `Approve <client> from <ip>? [y/N]` after printing connector URL + Claude Desktop steps | N; spinner, timeout 300 s, Ctrl-C skips (then `csb pending` / `csb approve`) | `--skip-consent` (consent never auto-approved by `--yes`) |
Plus one conditional: host key mismatch/unknown -> show fingerprint, ask to pin (default No). `--allow-wsl-automount` / prompt (default No): WSL `/mnt/c` writability changes automount for the whole distro.

Everything else is automatic and idempotent (§3). Runs as root (owner); refuses non-root with the exact `sudo csb setup`.

## 2. CLI
`csb setup [--check] [--reconfigure STEP]... [--yes] [--aliases a,b] [--hostname H] [--tunnel-name N] [--service-user csb] [--allow-wsl-automount] [--skip-consent] [--consent-timeout S]`
* default: checklist (one line per step `✔ done / ✖ pending / ⚠ blocked`, via `cli/ui`), then continue with pending steps.
* `--check`: detect() only, exit 0 if all done, else 1; changes nothing.
* `--reconfigure STEP`: forces run() of STEP (and re-verifies dependents).
* Spinner per running step; final panel (summary + next steps + connector URL); each failure = cause + fix hint (`SetupBlockedError.details.fix_hint`), exit code of the error.

## 3. State machine
Layering: `application/setup.py` (`SetupRunner`, steps, pure orchestration, ports only); detectors/provisioner/prompter/daemon client are adapters; `cli/cmd_setup.py` parses flags and wires. Resume = **detection, no state file**: each `SetupStep.detect()` inspects the real host (user exists, files+ownership, config keys, vault, TOTP confirmed...). Runner: topo-sort by `needs`; for each step `detect` -> done: skip (`changed=False`); pending: `run` then `verify` (fail => `SetupStepFailed`, stop, nothing later runs); blocked (dependency unmet/unfixable): report fix hint, stop. Non-secret choices flow via `SetupContext.answers`; on re-run they are re-derived from config (aliases, hostname, tunnel id).
Events: `SetupStepCompleted/Failed` published on the bus; audit subscriber appends them. Steps before the config exists buffer events and flush after `config` (audit sink needs the state dir).
Atomicity: each `run()` is all-or-nothing (temp+rename; on error roll back its own artefacts). Targets: target first (daemon `ticket_key_new` -> push -> commit local), as today, so a declined/failed push changes nothing locally.

## 4. Steps (id: detect -> run; pain point P# from LOG)
| id | needs | detect | run |
|---|---|---|---|
| preflight | - | euid 0, systemd, ssh, uv/python present | blocked + hint |
| service_user | preflight | user `csb` exists | `HostProvisioner.ensure_service_user` (as root plain `useradd`; **P: sudo -n useradd failed, chicken-egg with placeholder auth**: this step needs no config) |
| install | service_user | `/opt/csb` has bin/tools/python readable by csb, same version as running; `/etc/csb/install.json` | `install_tree` + `write_pointers` (**P: /root 0700 => csb cannot exec root's tool; python must live in /opt/csb/python**; `/etc/csb/config-path`) |
| cloudflared | preflight | binary + version vs latest | `update_cloudflared` (script, sha256 checksum): auto with a printed notice, never silently when offline (warn, continue if a working version exists) |
| aliases | preflight | aliases already in config | checklist from `HostProbe.ssh_aliases` + resolver; none preselected unless configured |
| tunnel | cloudflared | hostname+tunnel id+creds in config | propose: reuse existing named tunnel (+creds in root `~/.cloudflared`) else `create_tunnel` if cert.pem; hostname `csb-<user>.<zone>` (first zone; ask only if >1 zone... default first); nothing detectable -> explain + ask |
| config | install, aliases, tunnel | config valid (no placeholders), **root:csb 0640** (**P: loader refuses csb-owned; root `config set` refused key-owner**) | generate: builtin auth, grant_channels cli, defaults, aliases, hostname, egress `from=`; `write_config` |
| creds | tunnel, config | creds in service user's state, 0600 | `copy_tunnel_credentials` (**P: sandbox hid creds; /root untouched**) |
| dns | tunnel | `cloudflared tunnel route dns` already present | `route_dns` (idempotent) |
| egress | config | pinned CIDR == current egress | `HostProbe.egress_ip`; set `from=` per alias (**P: egress changed 45.x -> 138.x => doctor FAIL; DNS fix**) |
| hostkeys | aliases | each alias pinned | `host_key`: match -> pin silently; mismatch/unknown -> ask (default No) |
| keys | config | bridge key + ticket keys in vault | generated inside daemon after unlock (no plaintext on disk) |
| unit | install, config | hardened unit installed, linger, enabled | `install_unit` (**P: user unit needs linger + XDG_RUNTIME_DIR**) |
| harden | unit | `service harden --check` clean for non-global parts | `harden(allow_wsl_automount)`; only the /mnt/c automount item asks (§1), skipped items listed |
| daemon | unit | reachable and unlocked | q1: `DaemonControl.start_unlocked(pass)` (first-run vault creation; existing vault => unlock) (**P: target install needs unlocked daemon**) |
| totp | daemon | TOTP confirmed | `enrol_totp` -> `show_qr` -> q2 `confirm_totp(code)` (**P: root enrol blocked; unconfirmed TOTP left doctor red**) |
| targets | daemon, hostkeys, aliases | `TargetInstaller.status` installed per alias | q4 plan+confirm, via root ssh (**P: delegated install used csb's ssh ctx; install must run in the daemon/root context with the owner's ssh config**) |
| aliastest | targets | `alias test` ok | run test |
| connector | totp, dns | - | print URL `https://<host>/mcp` + Claude Desktop steps; q6 `wait_consent` -> `decide_consent` |
| doctor | all | doctor has no fail | run + render summary |

Ownership rules (WP-C tests): nothing created under `/root`; state under service user's dirs `csb:csb`; config `root:csb 0640`; pointers root 0644; credentials 0600 csb.

## 5. Ports (Amendment 10)
`SetupStep`, `SetupPrompter`, `HostProbe`, `HostProvisioner`, `DaemonControl` in `ports.py`. Adapters: `adapters/host_probe.py` (wraps `ssh_config_resolver`, `egress_ip`, `cloudflared`, `wsl`; ssh-keyscan via argv), `adapters/host_provisioner.py` (extracts from `cli/helpers.py` + `cmd_service.py`; adapters must not import `cli`, so the logic moves down and the CLI calls the adapter), `adapters/daemon_control.py` (control socket client), `cli/setup_prompter.py` (UI layer, `/dev/tty`, rich spinner; `NonInteractivePrompter`).

## 6. UI
`cli/ui/render_setup.py`: checklist rows with `Symbols`, `draw_section` summary panel, next-steps panel, `render_failure` with hint. Spinner via console status; plain (no colour/spinner) when not a TTY.

## 7. Security
Passphrase/codes: `/dev/tty` only, never argv/env/log/event/answers. `--yes` never approves consent, never pins a mismatching host key, never changes WSL automount. Host-key mismatch default No. cloudflared update verified by sha256 or aborted. Setup is agnostic (no project names; arch test).

## 8. Testing plan
* unit per step with fakes (detect/run/verify, failure -> hint, idempotent second run = all `changed=False`).
* runner: ordering, blocked propagation, `--check` read-only (fakes record zero mutations), `--reconfigure`.
* pty end-to-end of the whole wizard against fakes (passphrase x2, TOTP code, checklist, consent y/N, Ctrl-C skip).
* resume: kill after each step boundary, re-run completes; non-interactive: flags, missing-flag errors, refuse passphrase without TTY unless vault exists.
* regression test per pain point P# above (ownership, no /root files, /opt python readable by csb, creds copy, egress, config perms 0640 root:csb, target install with unlocked daemon, harden skips automount).
* docker e2e: `csb setup --yes --aliases ... --hostname ...` in the csb container vs sshd targets, pty feeding passphrase/TOTP.
* architecture: events 34, frozen hashes, layering (application imports ports only), agnostic.

## 9. README quickstart (WP-DOCS)
```
uv tool install <source>         # 1. install
sudo csb setup                   # 2. guided setup (re-run any time; --check to inspect)
csb on | csb off | csb status    # 3. daily
csb pending | csb approve <id> | csb deny <id>
```
SETUP.md becomes: wizard first, manual steps as "advanced/what the wizard does".

## 10. WP table (disjoint owned paths)
| WP | Model | Owns | Delivers / tests |
|---|---|---|---|
| WP-A core | sonnet | `src/csb/application/setup.py`, `application/setup_steps/**`, `tests/fakes/setup.py`, `tests/unit/setup/**`, audit subscriber lines for 2 events in `application/subscribers.py` | `SetupRunner(steps, prompter, bus, clock)` (`plan/check/run`), all 19 steps over ports, fakes of the 5 ports; tests: per step, runner ordering/blocked/idempotent/--check/--reconfigure, events published, resume |
| WP-B adapters | sonnet | `adapters/host_probe.py`, `adapters/host_provisioner.py`, `adapters/daemon_control.py`, refactor of `cli/helpers.py`+`cmd_service.py` call sites (only those), `tests/contract/test_host_*.py` | real impls of HostProbe/HostProvisioner/DaemonControl (cloudflared tunnel parsing, cert.pem zones, keyscan vs known_hosts, ownership rules); contract tests with tmp dirs + fake binaries; ownership/no-/root regression tests |
| WP-C cli+ui | sonnet | `cli/cmd_setup.py`, `cli/setup_prompter.py`, `cli/ui/render_setup.py`, `cli/main.py` registration, `composition.py` builder `build_setup()` | flags (§2), tty prompter + non-interactive prompter, rendering; tests: render snapshots, flag parsing, non-interactive refusals, pty prompter |
| WP-E2E | sonnet | `tests/e2e/test_setup_wizard.py` (pty vs fakes), `tests/integration/docker/**` setup scenario, `tests/regression/test_setup_pain_points.py` | whole-wizard pty, resume-after-kill, docker `csb setup --yes ...`; depends on A+B+C |
| WP-DOCS | haiku | `README.md`, `docs/SETUP.md`, `docs/cli/**` if any | 5-line quickstart, wizard walkthrough, troubleshooting by fix_hint |
| WP-ARCH | haiku | `tests/architecture/test_events.py` count 34, `tests/architecture/forbidden_tokens.txt` untouched, layering allowlist for new adapters | keep architecture tests green |
Order: A, B, C parallel (interfaces frozen); then E2E + DOCS; ARCH with A.

## 11. Open questions
1. `feat/on-first-run` not found on the remote at study time: names of its use case/ops (vault creation on first `csb on`) unknown; `DaemonControl.start_unlocked` is the seam; reconcile when it lands.
2. Zone detection: cert.pem only identifies the zone login; multiple zones need `cloudflared tunnel route` capability probing or the Cloudflare API. Default: first zone, ask if ambiguous.
3. Consent `ip`: confirm `ConsentRequested`/pending data exposes the client IP; if not, a non-frozen addition to the pending view is needed.
4. Non-root `csb setup`: refuse (decided) vs sudo re-exec.
5. Windows-side install (QR PNG to Desktop as in the log): terminal QR only (decided).

## 12. Resolution of the open questions (Amendment 11)
1. First-run vault creation = `application/secrets_admin.create_vault` (init -> migrate -> lock); `csb on`, `csb secrets encrypt` and the wizard share it. The wizard runs it in a forked child AS THE SERVICE USER (`daemon_control.run_as_user`), starts the unit, then unlocks over the control socket.
2. Zone ambiguity: unchanged (first zone, asked when `len(zones) > 1`).
3. Consent IP: captured at `begin_authorization` (`remote_addr`), carried by `AuthTxn`, `ConsentRequested` and the `consents` control op; the wizard asks "Approve <client> from <ip>?".
4./5. Unchanged (refuse non-root with the exact `sudo csb setup ...`; terminal QR only).
