# Contract requests from WP8 (CLI + doctor)

No frozen file is edited. Needs below target WP5 (`csb/composition.py`), not the frozen contracts.

## 1. `csb.composition.build_services(config_path: Path | None) -> csb.cli.runtime.Services` (WP5)
The layering guard forbids `csb.cli` from importing adapters/subprocess/sockets, so the CLI talks only to the
`Services` Protocol in `src/csb/cli/runtime.py` (authoritative signature list). `build_services` must construct it
(`store` = `TomlConfigStore(config_path or default)`; ports built per call from the loaded `Config`). Methods that
need adapter code:
- `control(op, args)` -> `control_socket.control_request` at `control_socket_path()`; return `None` on missing/refused socket.
  Ops expected from the daemon: `on {clear_panic}`, `off`, `panic`, `status`, `pending`, `approve {id}`, `deny {id}`.
- `ssh_effective(alias)` (`ssh -G`: hostname,user,port,proxyjump), `keygen(path, force)` (ssh-keygen ed25519, 0600, returns pub line),
  `egress_ip()`, `http_status(url)`, `binary_version(bin)`, `jwks_status(cfg)`, `jwt_selftest(cfg)` (local RSA key + JWKS via the real verifier),
  `ensure_service_user(name)`, `edit_file(path)` (`$EDITOR`), `serve(cfg, start_enabled)`, `exec_path()`, `default_supervisor()`.
- `installer(cfg, confirm)` -> `OpenSshTargetInstaller(aliases, confirm, allow_any_source={...})`; `cf_api(token, account, dry_run)`.
- `supervisor(kind)`: for systemd the object should expose `async reload()`; CLI calls it when present.

## 2. Control-socket daemon ops (WP5)
`on|off|panic|status` handlers (see INTEGRATION-NOTES §2) returning plain JSON. `status` data may carry `enabled`, `panic_locked`, `pending`, `last_calls`.
CLI falls back to `state.json` (+ tunnel `disable_ingress`, key revoke) when no daemon listens.

## 3. Missing port capability (informational, no change requested now)
`csb target install --create-user` is accepted but refused with exit 2: `TargetInstaller.install` has no create-user parameter.
