# Setup wizard integration reference (for e2e + docs WPs)

Branch `feat/setup-wizard` (merged: main, ST-A core, ST-B adapters, ST-C CLI; Amendment 11 in [CONTRACT-AMENDMENT-11.md](CONTRACT-AMENDMENT-11.md)).

## Command
`sudo csb setup [--check] [--reconfigure STEP]... [--yes] [--aliases a,b] [--hostname H] [--tunnel-name N] [--service-user csb] [--allow-wsl-automount] [--skip-consent] [--consent-timeout SECONDS=300]`
* Root only (`cli/runtime.ROOT_ONLY` has `("setup", None)`); non-root prints `sudo csb setup <same args>` and exits 1.
* `--check`: detect only, exit 0 when all steps done else 1. `--yes` (or global `--yes`) accepts install plans only; consent / host-key pin / WSL automount stay "No". No TTY (or `--yes`) => `NonInteractivePrompter` (`ConfigError("--<flag> is required ...")`; passphrase and TOTP code need a TTY).
* Failures: `SetupBlockedError` (code `setup_blocked`, exit 70; details `step`, `fix_hint`); Ctrl-C exit 130.
* Also: `csb pending --watch` (live view, a=approve d=deny n=next).
* Entry: `cli/cmd_setup.run_setup(st, opts)`; wiring `composition.build_setup(opts, prompter, config_path, on_event)`; runner `SetupRunner(steps, prompter, bus, clock)` with `plan(ctx)`, `check(ctx)`, `run(ctx)`; `SetupContext(opts, config_path, answers)`.

## Steps (id -> needs)
preflight () · service_user (preflight) · install (service_user) · cloudflared (preflight) · aliases (preflight) · tunnel (cloudflared) · hostkeys (aliases) · config (install, aliases, tunnel, hostkeys) · creds (tunnel, config) · dns (tunnel) · egress (config) · keys (daemon, config) · unit (install, config) · harden (unit) · daemon (unit) · totp (daemon) · targets (daemon, hostkeys, aliases, keys) · aliastest (targets) · connector (totp, dns) · doctor (all). The runner topo-sorts (`keys` runs after `daemon`).

## Prompt texts (exact; `FakeSetupPrompter.confirms` matches by substring)
* `Aliases to expose to the bridge` (checklist) · `Public hostname` (text) · `Pin {match|mismatch|unknown} host key of {alias} ({fingerprint})?` (confirm, default No) · `Change WSL automount (affects the whole distro)?` (default No)
* `Install on {alias}?` (confirm, default Yes; plan in `why`)
* daemon: no vault => `secret_twice("Choose the unlock passphrase")`; vault exists => `secret("Unlock passphrase")` (single entry)
* totp: `code("6-digit code from your authenticator")` after `show_qr(otpauth_uri)`
* connector: `notice("Add the connector in Claude Desktop", ["URL: https://<host>/mcp", "<Claude Desktop steps>"])`, then `wait_consent` (spinner "Waiting for the MCP client to connect (up to Ns, Ctrl-C skips) ..."), then `Approve {client_name} from {ip}?` (default No; `unknown IP` when no IP) -> `decide_consent`.

## Ports (ports.py)
* `SetupPrompter`: `secret_twice`, `secret`, `notice`, `code`, `text`, `confirm`, `checklist`, `show_qr`, `wait_consent`. TTY impl `cli/setup_prompter.TtyPrompter(ui, ask=, secret=, poll_s=)`; `NonInteractivePrompter(opts)` (`notice` prints to stderr). Fake: `tests/fakes/setup.FakeSetupPrompter` (`calls`, `notices`, `qr`, `waited`).
* `SetupHost` + `ConfigState(status: absent|invalid|bad_perms|ok, cfg, detail)`; adapter `adapters/host_probe.SystemSetupHost(config_path, probe=, daemon=)`; fake `FakeSetupHost`. Acting calls delegate to the installed CLI (`csb --config C --json target plan|status|install <alias> --yes`, `alias test`, `doctor`).
* `default_steps(probe, prov, daemon, prompter, opts, *, host, resolver, rerun_command="sudo csb setup")`.
* `DaemonControl` adapter `SocketDaemonControl(config_path, create_vault=)`: `start_unlocked(pw)` = `create_vault` (child process AS the service user, `daemon_control.run_as_user`, runs `composition.setup_create_vault` -> `secrets_admin.create_vault`; no-op if vault exists) -> `systemctl --user start csb.service` as the service user when the socket is down (waits `START_WAIT_S`=15 s) -> `unlock` over the control socket. Extra: `op(name, args)`.

## Daemon control ops used
`status` (`vault`, `vault_present`, `auth.totp_confirmed`, `sessions.count`), `totp_enroll`, `totp_confirm {code}`, `consents` (rows: `client_id`, `client_name`, `redirect_host`, `created_at`, `expires_at`, `code`, **`remote_addr`**), `consent {code}`, `consent_deny {code}`, `unlock {passphrase}`, **`keys_ensure {check?}`** (root only; `{complete, ssh_key, ticket_missing}`).

## Consent IP (Amendment 11c)
`/authorize` -> `oauth_http._RequireS256` stores `scope[REMOTE_ADDR_KEY]` (H7-resolved) in a ContextVar -> `begin_authorization(remote_addr=)` -> `AuthTxn.remote_addr` + `ConsentRequested.remote_addr` -> `consents` op -> `PendingConsent.ip`. `None` for non-proxied/local.

## Shared vault creation (Amendment 11d)
`application/secrets_admin.py`: `MigrateResult(migrated: tuple[str,...], totp_discarded: bool)`, `migrate(vault, plaintext_paths)`, `create_vault(vault, plaintext_paths, passphrase)` (init -> migrate -> lock("cli")). Users: `csb on` (`cmd_bridge._first_run`, then `unlock` via `composition.unlock_cli`), `csb secrets encrypt`, wizard. `cmd_secrets.migrate` removed.

## Events
`SetupStepCompleted(step, changed, duration_ms)`, `SetupStepFailed(step, code, message)` (never secrets); buffered until step `config` is done, flushed on exit otherwise. `ConsentRequested` now carries `remote_addr`.

## e2e notes
* Do not assert on the real daemon without an unlocked vault: `keys`, `totp`, `targets`, `connector` need it.
* Target install, alias test and doctor run the installed `csb` as subprocess (long timeouts: 300 s install, 120 s test/doctor).
* Not exercised by unit tests here (no docker/root): `run_as_user` fork+setuid, `_start_unit`, `SystemSetupHost`, op `keys_ensure`.
