# Application API (WP5) — for the CLI (WP8)

Source of truth: `src/csb/application/__init__.py` (docstring lists signatures). CLI must reach everything through `csb.composition`; never import `csb.adapters.*`.

## composition (`src/csb/composition.py`)
```python
def build(config_path: Path | None = None, *, confirm: Callable[[str], Awaitable[bool]] | None = None,
          check_perms: bool = True) -> App
    # confirm = target-install plan confirmation (None => always refuse => UserAbortError). --yes => `async def _yes(_): return True`
async def serve(config_path: Path | None = None, *, start_enabled: bool = False, allowed_uids: Collection[int] | None = None) -> None
    # `csb serve [--start-enabled]`: drift check (refuse on drift) -> tunnel start -> (enable unless panic-locked) -> MCP server + control socket + idle loop.
def control_socket_path(state_dir: Path) -> Path           # $XDG_RUNTIME_DIR/csb/control.sock else <state>/run/control.sock
async def run_op(app: App, op: str, args: dict | None = None) -> Any
    # op in on|off|panic|status|pending|approve|deny. Tries the control socket (server running); on connection failure
    # falls back to the local use case for on/off/panic/status (writes state.json); pending/approve/deny need the server
    # (raises CsbError "server not running"). Server-side errors are re-raised as the CsbError subclass (code preserved).
    # args: on {"clear_panic": bool}; approve/deny {"id": <prefix>=6+ chars}
```
`App` (dataclass): `cfg: Config`, `store: ConfigStore`, `clock`, `bus: AuditedBus`, `state: BridgeStateService`, `bridge: SetBridgeState`, `panic: Panic`, `status: Status`, `decide: DecideApproval`, `drift: CheckDrift`, `config_apply: ConfigApply`, `aliases: AliasAdmin`, `tunnel_admin: TunnelAdmin`, `service_admin(supervisor=None) -> ServiceAdmin` (method), `serve_uc: Serve`, `cli_channel`, `facade`, `ssh: SshExecutor`, `tunnel: TunnelController`, `audit: FileAuditSink`(AuditSink), `verifier: AccessVerifier`, `channels`.
Registries (config-keyed, unknown => `ConfigError`): `TUNNEL_PROVIDERS`, `AUTH_PROVIDERS`, `APPROVAL_CHANNELS`, `SUPERVISORS`. `app.service_admin("systemd_user|launchd|foreground")` builds the supervisor + unit text.

## Use cases (`csb.application`)
| Use case | Call | Notes |
|---|---|---|
| `SetBridgeState` | `await app.bridge.enable(actor="cli", clear_panic=False)` / `disable(actor="cli")` -> `BridgeStatus(enabled, panic_locked, key_revoked, unreadable)` | enable while locked w/o clear_panic => `PanicLockedError` (exit 13) |
| `Panic` | `await app.panic.trigger()` -> `PanicReport(key_revoked, ingress_disabled, warnings, revocation_steps)` | CLI prints `revocation_steps`; `--yes` handled by CLI |
| `Status` | `await app.status.get()` -> `StatusReport.as_dict()` | enabled, panic_locked, pending, last_call(s), tunnel, audit_head, metrics. CLI adds drift/public reachability itself |
| `CheckDrift` | `await app.drift.run(raise_on_drift=False)` -> artefact list | publishes `ConfigDriftDetected` |
| `ConfigApply` | `app.config_apply.run(dry_run=False)` -> changed paths | only writer of generated artefacts |
| `AliasAdmin` | `list()`, `add(name, read_patterns=())`, `remove(name)->hint`, `await test(name)` | allowlist entry only (host/user/key live in the owner's `~/.ssh/config`) |
| `TunnelAdmin` | `await setup()`, `await status()` | |
| `ServiceAdmin` | `await install(start=True)` (supervisor.install -> `reload()` when present -> start), `uninstall()`, `status()`, `start()`, `stop()` | |
Control-socket approvals: `csb pending|approve|deny` go through `run_op`.

## Behaviour contracts
- Tool errors: `CsbError` subclasses (`code`, message). Order: bridge state -> alias allowlist -> rate limit -> classify -> approval -> run. `ssh_read` on an alias without `read_without_approval` requires approval; `ssh_exec` always.
- Approved results carry `approval_id`; a wait longer than `MCP_WAIT_S` returns `{"status":"pending","approval_id":...}` and `ssh_poll` resumes; consumed id => `approval_replay`.
- Events: published after state persisted; write-ahead audit for `CommandRequested`, `ApprovalGranted`, `CommandStarted` (audit failure => `CsbError`, no action).
- Panic persists `state.json` {enabled:false, panic_locked:true} first; a restarted server stays locked; `csb on --clear-panic` clears the lock.
- e2e: entrypoint should run `csb serve --start-enabled`.
