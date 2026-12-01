# Contract Amendment 13 — "simple model"

Frozen files changed (hashes re-recorded in `tests/architecture/frozen_hashes.json`): `ports.py`, `events.py`, `errors.py`, `config/schema.py`.
The rest of the tree does NOT compile against them until the WPs in `docs/STUDY-SIMPLE.md` §9 land (WP-G deletes what the new contract no longer names). Design rationale: `docs/STUDY-SIMPLE.md`.

## 1. Ports
| Change | Detail |
|---|---|
| REMOVED | `TicketMinter`, `SecretVault`, `SshAgent`, `TargetInstaller`, `SshConfigResolver`, `SshHostConfig`, `Notifier`, `Notification`, `PendingConsent`, `HostKeyCheck`; `SshExecutor.scan_host_key`; `SshRequest.agent_sock/ticket`; `OAuthStore.pending_consents`; `OAuthService.poll_login/approve_consent/deny_consent/pending_consents`; `OAuthClient.consented`; `AuthTxn.consent/consent_code/totp_ok`; `LoginStatus` `wait_consent`,`denied`; `SetupPrompter.secret_twice/secret/wait_consent`; `SetupOptions.consent_timeout_s/skip_consent`; `DaemonControl.locked/start_unlocked/pending_consents/decide_consent`; `SetupHost` vault/keys/target members and `host_key_line`; `HostProbe.host_key` |
| CHANGED | `SshExecutor` = `run` + `probe` only (probe = `true` on the alias). `ApprovalChannel.name` only `"cli"`. `RevokeReason` += `idle`, `migration`. `SetupOptions` += `first_grant_timeout_s`, `owner`, `migrate_only`. `SetupPrompter.wait_first_grant(poll, timeout_s)->bool`. `SetupHost` redefined (see file). `HostProvisioner.install_executor_units`, `copy_tunnel_credentials` chowns to the service user in its STATE dir |
| NEW | `ExecutorControl` (`status`, `set_on`), `ExecutorStatus`, `LegacyInventory`, `LegacyReport`, `LegacyCleaner` |

## 2. Executor wire protocol (v1) — AF_UNIX SOCK_STREAM `executor.socket_path`
Framing: 4-byte big-endian length + UTF-8 JSON object; request length ≤ `EXECUTOR_MAX_REQUEST_BYTES` (larger => close). One request per connection (client closes after reply). Read timeout 5 s per frame.
Request: `{"v":1,"op":"exec"|"probe"|"status"|"set_on", ...}`
* `exec`: `{"alias":str,"argv":[str,...],"timeout_s":int,"max_output_bytes":int}`; `probe`: `{"alias":str}`; `set_on`: `{"on":bool,"reason":str}`.
Reply: `{"ok":true, ...}` or `{"ok":false,"code":"<errors.py code>","message":str}`.
* exec/probe ok: `{"exit_status":int,"stdout":str,"stderr":str,"truncated":bool,"duration_ms":int}` (stdout/stderr decoded `utf-8, errors=replace`; the per-stream cap is `min(req, executor.max_output_bytes)`).
* status ok: `{"on":bool,"since":iso|null,"aliases":[...],"inflight":int}`.
Error codes returned: `bridge_disabled`, `alias_not_allowed`, `ssh_error`, `ssh_timeout`, `host_key_mismatch`, `access_denied` (peer not permitted), `executor_unavailable` (malformed frame/version/overload `max_concurrent`). Client maps `code` -> exception class (unknown -> `ExecutorUnavailableError`). Every non-OK path and every exec is audited by the executor, never the request's stdout.

## 3. Executor behaviour (frozen, tested by WP-A)
1. **Peer check first**, before reading: `SO_PEERCRED`. service uid (`getpwnam(server.service_user)`) may `exec/probe/status/set_on(false)`; owner uid (`executor.owner`) and uid 0 may do everything, incl. `set_on(true)`; everyone else: close, audit `access_denied`.
2. **Config**: read `SYSTEM_CONFIG_POINTER` -> config; refuse to start/serve (fail closed) unless the file is owned by uid 0 and not group/other-writable and its dir likewise. Re-read on mtime change per request; invalid => deny everything.
3. **State**: `EXECUTOR_STATE_PATH` `{"on":bool,"since":iso}` (0600 owned by the executor user, atomic write); missing/corrupt => OFF. `exec/probe` while OFF => `bridge_disabled` (no ssh spawned).
4. **Validation**: alias must be in `aliases` AND match `[A-Za-z0-9_][A-Za-z0-9._-]{0,63}`; argv: 1..256 items, each non-empty str, no NUL, ≤ 8192 bytes, total ≤ 65536; `timeout_s` and `max_output_bytes` clamped to config maxima (never raised). Violations => `alias_not_allowed` / `ssh_error`(message `invalid_argv`).
5. **Spawn** (asyncio, `shell=False`, `stdin=DEVNULL`, `start_new_session=True`, env = `PATH`,`HOME`,`LANG=C.UTF-8`,[`SSH_AUTH_SOCK` from config]): `ssh -o BatchMode=yes -o ConnectTimeout=<ssh.connect_timeout_s> -o StrictHostKeyChecking=yes -o ClearAllForwardings=yes -o ForwardAgent=no -o ForwardX11=no -o PermitLocalCommand=no -o ControlPath=none -T -- <alias> <remote>` where `<remote>` = `" ".join(shlex.quote(a) for a in argv)` (ssh re-joins args for the remote shell; quoting preserves argv semantics). Host keys: the owner's own `known_hosts`; an unknown/changed key fails (`host_key_mismatch`), never auto-accepted. The owner's ssh_config applies (aliases, ProxyJump).
6. **Limits**: read both pipes concurrently with a cap; on timeout or cap breach `killpg(SIGKILL)` of the process group, reap; on cap breach return `truncated=true`. `max_concurrent` simultaneous execs, excess => `executor_unavailable`.
7. **Audit** (`EXECUTOR_AUDIT_PATH`, hash chain via `domain/audit_chain`): `{ts, op, peer_uid, alias, argv (clipped audit.max_arg_chars), exit_status|code, duration_ms, bytes}`. Never stdout/stderr.
8. **Lifecycle**: systemd socket activation (`csb-executor.socket` ListenStream=`socket_path`, SocketUser=`owner`, SocketGroup=`service user`, SocketMode=0660, DirectoryMode=1770: sticky, group-writable so the service user can create `control.sock` beside `executor.sock`) + `csb-executor.service` (`User=<owner>`, ExecStart `python -m csb.adapters.executor_server`, `NoNewPrivileges`, `ProtectSystem=strict`, `ReadWritePaths=` state+log dirs, `ProtectKernelTunables/Modules`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`, `PrivateTmp`, `CapabilityBoundingSet=` empty, `LockPersonality`); exits after `idle_exit_s` idle. Daemon unit gets `BindPaths=/run/csb`. No TCP listener.

## 4. Events / errors
* Events REMOVED (8): `TicketIssued`, `TicketKeyRotated`, `InlineApprovalIgnored`, `BridgeUnlocked`, `BridgeLocked`, `UnlockFailed`, `ConsentRequested`, `ConsentDenied`; `AuthorizationGranted.consent` removed. ADDED (2): `GrantsRevoked(reason: off|idle|panic|migration, count)`, `LegacyCleaned(kind, ref)`. `ALL_EVENTS` 34 -> 28 (`tests/architecture/test_events.py` count updated by WP-G). Producers/consumers: GrantsRevoked <- BridgeStateService/PanicService/IdleWatcher, audit subscriber; LegacyCleaned <- MigrateLegacy use case, audit subscriber.
* Errors REMOVED: `EgressMismatchError`, `ConsentNotFoundError`, `TicketError`, `BridgeLockedError`, `UnlockFailedError`, `WeakPassphraseError`, `TargetInstallError`. ADDED: `ExecutorUnavailableError` (`executor_unavailable`, 32), `MigrationError` (`migration_failed`, 71).

## 5. Schema (`SCHEMA_VERSION` 2; v1 files => `ConfigError("run: sudo csb migrate")`)
* REMOVED: `TicketCfg`, `VaultCfg`, `NtfyCfg`, `TelegramCfg`, `WebhookCfg`, `SshCfg.key_path/known_hosts_path`, all `AliasCfg` connection/gate/egress fields (`host,user,port,proxy_jump,host_key*,egress_cidrs,target_gate,allow_*,read_without_approval`), `BridgeCfg.egress_check_url`, constants `GATE_*`, `DEFAULT_EGRESS_CHECK_URL`, `auth.builtin.require_cli_consent_for_new_client/consent_scope/revoke_grants_on_off`, `ApprovalCfg.grant_channels/mode first_wins`, the egress model validator.
* ADDED: `ExecutorCfg` (`[executor]`), `bridge.revoke_on_off` (default **true**), `approval.mode` `none|writes|all` (default **none**), executor constants (`EXECUTOR_SOCKET_PATH`, `EXECUTOR_STATE_PATH`, `EXECUTOR_AUDIT_PATH`, `EXECUTOR_MAX_REQUEST_BYTES`, `STATE_FILE_MODE`), alias-name validator.
* CHANGED defaults: secret/state paths (`totp_secret_file`, `store_path`, `audit.path`, `tunnel.credentials_file`) are relative to the **service user's state dir** (never the root-owned config dir). `auth.builtin.session_max_age_days` keeps default 30 (configurable). `bridge.idle_auto_off_minutes` default 120 (0 = off); idle-off revokes when `revoke_on_off`.

## 6. Behaviour contracts for non-frozen code
* `csb on` (root): `ExecutorControl.set_on(True)` then daemon control `on` (tunnel up). No prompt. `csb off`: executor off, daemon off (tunnel down), `revoke_all("off")` iff `bridge.revoke_on_off`, publish `BridgeDisabled` (+`GrantsRevoked`). Idle watcher does the same with reason `idle`. `csb panic`: executor off + `systemctl stop csb-executor.socket csb-executor.service` + revoke all + tunnel stop + `PanicTriggered`.
* Daemon `ExecuteCommand`: classify (only when `approval.mode != none`) -> `SshExecutor.run` (ExecutorClient). Never touches keys. Executor OFF/unreachable => errors above, the use case adds no fallback.
* OAuth: TOTP success mints the code directly (no consent state). Login page has no wait page.
* Wizard steps (ids, order): `preflight, service_user, install, cloudflared, aliases, executor, tunnel, config, units, totp, connector, doctor`; `legacy` runs first when `host.legacy_found()` is non-empty (also standalone as `csb migrate`). `connector` prints the exact Claude instructions and waits `first_grant_timeout_s` via `wait_first_grant`; no consent prompt.
* Migration (§8 of the study): TOTP seed is ALWAYS discarded and re-enrolled; tunnel credential is copied to the service user's state dir (chown, 0600) and the old copy removed; oauth.db kept (hashed tokens) but all grants revoked (`migration`).

## Addendum (integration)
* `SetupHost.set_bridge(on: bool)` is a port method (executor + daemon/tunnel ON/OFF together; the `connector` step calls it directly). `frozen_hashes.json` re-recorded.
* Daemon control socket = `<dir of executor.socket_path>/control.sock` (mode 0666 only inside the closed sticky dir, SO_PEERCRED = authority: service user, root, `executor.owner`), so a non-root owner can run `csb on|off|status`. The unit binds that dir.
* `GrantsRevoked` is published by BridgeState (off/idle), Panic (panic) and MigrateLegacy (migration); `OAuthService.revoke_all` emits `SessionRevoked` only for its own reasons.
* Migration revokes with the daemon stopped by opening `oauth.db` as the service user (`run_as_user`).
* `SetupHost` stays free of vault/key members; `ALIAS_RE` (loader) = executor alias regex (no leading `-`).
