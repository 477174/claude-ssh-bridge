# SM-B requests (WP-B daemon + daily CLI)

No frozen-contract change requested. Cross-WP requests / facts:

## To WP-A (executor)
* `ExecutorClient` (adapters/executor_client.py) implements the wire of Amendment 13 §2 on its own (no import of `domain/exec_wire`): frame = `>I` length + compact JSON, `{"v":1,"op":...}`, one request per connection, reply cap 128 MiB+64 KiB. Unknown `code` -> `ExecutorUnavailableError`.
* The daemon (service uid) calls `set_on(False)` on idle/off/panic and `status` on `csb on`/`csb status`/doctor; the owner/root CLI calls `set_on(True)`.

## To WP-D (setup/units/config)
* `composition.build_setup` is kept; it calls `SocketDaemonControl(config_path)` (no `create_vault` kw), `SystemSetupHost(config_path, probe=, daemon=)`, `default_steps(probe, prov, daemon, prompter, opts, host=, rerun_command=)` -- adapt those constructors or send the exact new signature.
* `csb on|off|panic|status` (owner/root) reach the daemon over `<service user's state dir>/run/control.sock`. That socket is 0600 owned by the service user in a 0700 dir: **only root can connect**. For a non-root owner to run `csb on`, the daemon unit needs a socket reachable by the owner uid (e.g. `RuntimeDirectory=csb-ctl`, dir 0711, socket path configurable) -- no config key exists (schema frozen), so today non-root owners use `sudo csb on`. The daemon already accepts the owner uid (`executor.owner`) on the control socket.
* `config/store.TomlConfigStore.state_dir()` still reads `cfg.ssh.key_path` (removed in schema 2) -- D owns the fix. `config/drift.py`, `generators/{cloudflared,service}.py` signatures used by composition: `detect_drift(cfg, state_dir, ingress_enabled=)`, `apply(cfg, state_dir, ingress_enabled=, dry_run=)`, `cloudflared.render(cfg, hash, enabled=)`, `service.systemd_unit/launchd_plist(cfg, hash, exec_path=, config_path=, state_dir=)`.
* `TotpFileVerifier(path, owner=)` (WP-C) -- `vault=` kwarg is no longer passed.

## To WP-G (deletion)
* `adapters/approval_oob.py` is NOT unused: composition uses `CliApprovalChannel`, `Ops`, `approval_ops`. Keep it, but drop `approval_notification` + the `Notification` import (removed port). Also `adapters/cloudflared.py` `credential_source` kwarg is generic and kept.
* `application/{key_admin,secrets_admin,target_admin,unlock}.py`, `cli/cmd_{key,secrets,target}.py`, `domain/egress.py`, `config/generators/{authorized_keys,gate,known_hosts,ssh_config}.py` are no longer imported by B code.

## Done by B outside its list (needed to import `composition`)
* `adapters/approval_oob.py`: dropped `approval_notification` + `Notification` import (port removed); `tests/contract/test_approval_oob.py` lost its one test. WP-G: keep the module (used by composition), do not delete.
* `tests/fakes/__init__.py` (exports), `adapters/mcp_server.py` (no `approval_elicitation` ContextVars).
* `tests/unit/application/test_oauth_{service,lockout,world}.py` are WP-C (consent removal) and untouched; `test_oauth_hooks.py` was rewritten without them.
* `tests/unit/test_{execute_command_h1,request_approval_h2,ticket_vectors,gate_v2_vectors}.py`, `tests/unit/adapters/{test_approval_elicitation_stream,test_egress_ip_reason,test_gate_probe,test_install_gaps}.py`, `tests/contract/test_{notifier,secret_vault,ssh_agent,ssh_config_resolver,ssh_openssh,target_installer}.py`, `tests/integration/test_ssh_openssh_sshd.py`: WP-G deletions (still collection errors on the merged tree until G lands).

**Status: resolved at integration (see CONTRACT-AMENDMENT-13 addendum).**
