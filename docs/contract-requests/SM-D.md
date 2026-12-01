# SM-D: requests / wiring notes for WP-D (setup wizard + units + migration)

No frozen file is changed. Everything below is composition wiring (B) or an optional port addition for the orchestrator.

## 1. Wiring for `composition.build_setup` (B owns `composition.py`)
```python
default_steps(probe, prov, daemon, prompter, opts, *, host, migrate=None, rerun_command="sudo csb setup")   # `resolver=` is GONE; `migrate` is new
SystemHostProbe(owner=opts.owner, service_user=opts.service_user)                                          # owner = --owner | SUDO_USER | invoker (root)
SystemHostProvisioner()                                                                                     # + install_executor_units(owner, user)
SocketDaemonControl(config_path)                                                                            # `create_vault` kw removed; new `stop()`, `ensure_up()`
SystemSetupHost(config_path, probe=, daemon=, executor=ExecutorClient, ssh=ExecutorClient, owner=opts.owner)  # executor: ExecutorControl, ssh: SshExecutor
SystemLegacyCleaner(ssh_for=owner_ssh_run, clock=clock, roots=(service_home, Path("/etc/csb")))             # adapters/legacy_cleaner.py
SystemLegacyFiles(pointer=Path(SYSTEM_CONFIG_POINTER), service_home=lambda: <service user home or None>)
MigrateLegacy(host=host, cleaner=cleaner, prov=prov, files=files, bus=bus, clock=clock, prompter=prompter,
              stop_services=daemon.stop, revoke_all=<async () -> int>)                                       # application/migrate_legacy.py
```
`revoke_all` must work with the daemon STOPPED (migration stops it first): e.g. a callable that opens `oauth.db` as the service user (`run_as_user`) and calls `OAuthStore.revoke_all("migration", now)`; returns the count (published as `GrantsRevoked(migration, count)`).
`ExecutorClient` is used from the root process (peer uid 0 = allowed incl. `set_on(True)`).

## 2. Control-socket ops the wizard uses (B owns control_socket.py)
`status` -> `{"auth": {"totp_confirmed": bool}, "sessions": {"count": int}}`; `totp_enroll` -> `{"otpauth_uri": str}` (must create a FRESH seed in the service user's state dir when none exists; seed file 0600 service-owned); `totp_confirm {code}` -> `{"confirmed": bool}`; `on` / `off`.
`off` revokes grants when `bridge.revoke_on_off`; the connector step therefore calls `set_bridge(False)` ONLY when no grant was obtained (never right after a successful first grant: it then leaves the bridge ON and tells the user to run `sudo csb off`).

## 3. Optional port addition (orchestrator decision)
`SystemSetupHost.set_bridge(on: bool)` (executor + daemon/tunnel ON/OFF together) is used by the `connector` step through `getattr(host, "set_bridge", None)`; it is NOT in the frozen `SetupHost`. Without it the connector step still prints the instructions and waits, but the tunnel is only up if the user ran `sudo csb on`. Request: add `async def set_bridge(self, on: bool) -> None` to `SetupHost` (next amendment); until then the duck-typed call is a no-op for hosts without it.

## 4. Behaviour other WPs must follow
* `tunnel.credentials_file` and every other secret path are state-relative: resolve with `csb.config.loader.state_path(raw, state_dir)` (cloudflared controller, doctor, totp/oauth adapters). `generators.cloudflared.render(..., state_dir=)` and `drift` already do. The daemon unit binds `/run/csb` and the state dir (rw); there is no separate credential bind.
* `TomlConfigStore(path, state_dir, ..., owner_uid=0)` and `load_config(..., owner_uid=0)` now REQUIRE a root-owned config (`owner_uid=None` skips, tests only). `store.state_dir()` = the service user's state dir when that account exists and is not the current user.
* v1 config text (`schema_version = 1` / `[vault]` / `[ticket]`) => `ConfigError("... run: sudo csb migrate", fix_hint="sudo csb migrate")` from `parse_config`.
* Doctor (B): the wizard leaves the executor OFF unless a client connected, so `executor off` must be WARN (not FAIL) or the final `doctor` step blocks; it must also not FAIL on "TOTP unconfirmed" before the TOTP step (it runs after).
* Executor units are installed by `HostProvisioner.install_executor_units` from `config.generators.executor` (`csb-executor.socket` + `.service`, `ExecStart=<install python> -m csb.adapters.executor_server`); the python path is `<dir of the install exe, resolved>/python`.
* `main.py`: `cmd_setup.register` now registers `setup` AND `migrate` (`--dry-run --yes --owner`); `cmd_init.register` registers a stub `init` that only points to `sudo csb setup`.
* `sshconf.py` and `cli/cmd_alias.py` (B) still use the old per-alias `host/user/port` ssh-config fallback; `AliasCfg` no longer has them (B/G to drop).
* G: nothing of mine imports `adapters/{ssh_openssh,ssh_config_resolver,egress_ip,...}` or `config/generators/{authorized_keys,gate,known_hosts,ssh_config}` any more. `tests/unit/config/test_egress_cfg.py` was removed here.

**Status: resolved at integration (see CONTRACT-AMENDMENT-13 addendum).**
