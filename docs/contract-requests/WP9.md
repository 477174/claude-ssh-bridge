# WP9 contract requests (frozen files NOT edited)

Needed by the agreed user decisions; e2e (`docker/csb/config.toml`) already assumes them. Until accepted, config load fails (`extra="forbid"`).

## schema.py
- `ServerCfg.idle_off_minutes: int = Field(120, ge=0)` — auto-off after N idle minutes (0 = never). e2e uses 1.
- `AliasCfg.read_without_approval: bool = False` — per-alias; `ssh_read` skips approval only when true (replaces reliance on global `approval.approve_read`).
- `AliasCfg.require_from: bool = True` (or equivalent) — `from=` required; empty `egress_cidrs` ⇒ refuse (optional; e2e only needs the mismatch refusal below).

## errors.py
- `EgressMismatchError(CsbError)`: `code="egress_mismatch"`, `exit_code=24` (ssh range) — raised by ExecuteCommand when current egress IP ∉ `alias.egress_cidrs`.

## Behavioural assumptions made by tests (not frozen, please honour or tell WP9)
- MCP tool results: single JSON text content; success carries `stdout/stderr/exit_status` and, for approved calls, `approval_id`; errors set `isError` and the text contains the `errors.py` `code`.
- Elicitation prompt message contains alias and the exact argv; content field `decision` = `approve|deny`.
- `csb off` ⇒ server stops (refused connection) or answers `bridge_disabled`; `csb panic --yes` ⇒ `panic_locked`/refused even if `csb serve` restarts; `csb on` exits non-zero while panic-locked.
- Real-adapter discovery in `tests/contract/suites/harness.py`: class-name candidates + ctor args matched by parameter name (`cfg|config`, `path`, `clock`, `client|http_client`, `state_dir`, `key_path`, `known_hosts_path`, …). Exposed seams: `approval_oob` channel must offer async `decide(approval_id, verdict, approver)`; `TargetInstaller.status` returns `{"installed": bool}`; `ProcessSupervisor.install(name, unit_text)` for `foreground` treats `ExecStart=` as the command.
