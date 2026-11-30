# WP2 contract requests (schema.py frozen; WP2 coded against the frozen version)

1. `[bridge] idle_auto_off_minutes: int = 120` — missing: add `BridgeCfg` + `Config.bridge`.
2. `AliasCfg.allow_any_source: bool = False` — missing. Until added, `generators.authorized_keys.render(..., allow_any_source=)` takes it as a kwarg (default False => `from=` required, empty cidrs raise ConfigError; True => UserWarning). Note frozen docs (§10) say empty `egress_cidrs` => no `from=`; WP2 follows the user decision (required).
3. `AliasCfg.read_without_approval: bool = False` — missing (per-alias approval-free `ssh_read`, default false). `ApprovalCfg.approve_read` is global only.
4. `AliasCfg.host_key` (full known_hosts key type + base64) — only the fingerprint is stored, so known_hosts cannot be regenerated/drift-checked from config. `generators.known_hosts.entry()` verifies key vs fingerprint; known_hosts is excluded from drift until this exists.
5. systemd unit uses `ProtectHome=tmpfs` + `BindReadOnlyPaths=<config>` + `BindPaths=<state>` (instead of S3's `ProtectHome=yes`) so config/state under $HOME stay reachable; STUDY S3 wording should be amended.
6. `csb-gate` missing `/etc/csb/gate.conf` => mode=open (no deny); malformed/unreadable => reject. Ping is `csb-gate v1` (zero args, STUDY §10); `SshExecutor.probe` docstring says `--ping` — WP3 should use the §10 wire form.
