# Contract Amendment 7 (security hardening round, audit F1-F22)

Applies the frozen-file changes for `docs/STUDY-HARDENING.md`. All additions are signature/type/config-only (no logic). Defaults keep every existing config loadable (`extra="forbid"` unaffected).
Architecture guards `test_events` (producer+consumer for the 3 new events) and `test_frozen_contracts` are red/green as follows: frozen hashes are re-recorded in this commit (green); `test_events` stays red until WP-B (producers) and WP-F (audit consumers) land (expected).

| # | Change | File |
|---|---|---|
| a | `GATE_WIRE_VERSION = "v2"`; consts `GATE_TICKET_KEY_PATH`, `GATE_NONCE_DIR`, `SYSTEM_CONFIG_POINTER`. | config/schema.py |
| b | New `TicketCfg` (`ttl_s` 5..60 default 60, `skew_s` 0..30 default 5, `key_dir`) as `Config.ticket`. | config/schema.py |
| c | `ApprovalCfg.grant_channels: tuple[Literal["cli","elicitation"],...] = ("cli",)`; `AliasCfg.allow_inline_approval: bool = False`. | config/schema.py |
| d | `TunnelCfg.min_version = "2026.11.2"`; `AuditCfg.trust_cf_connecting_ip=True`, `security_window_h=24`; `BuiltinAuthCfg.max_pending_txns_per_client=10`, `max_pending_txns=50`. | config/schema.py |
| e | `SshRequest.ticket: str \| None = None`; `SshExecutor.probe` doc: `csb-gate v2 ping` -> `csb-gate ok 2 <epoch> <yes\|no>`. | ports.py |
| f | New Protocol `TicketMinter` (`mint`, `rotate`, `destroy`). | ports.py |
| g | `TargetInstaller.plan/install` += kw `ticket_key: str \| None = None`; new `rotate_ticket_key`, `prune_backups`. | ports.py |
| h | `AuditSink.segments()`, `AuditSink.recent(event_types, since)`. | ports.py |
| i | `OAuthStore.count_txns(now, client_id=None)`, `delete_expired_txns(now)`. Fake + sqlite + contract suite updated by WP-C. | ports.py |
| j | Errors `TicketError` (25), `TooManyPendingError` (26). | errors.py |
| k | Events `TicketIssued`, `TicketKeyRotated`, `InlineApprovalIgnored`; `remote_addr: str\|None=None` added to `TokenReuseDetected`, `LoginLockedOut`, `ConsentRequested`; `ALL_EVENTS` extended. | events.py |
| l | Fixture `tests/fixtures/gate_wire_v2.json` = authoritative wire vectors (read-only for WPs; changes need a contract request). | tests/fixtures |
| m | Frozen hashes re-recorded. | tests/architecture/frozen_hashes.json |

## 1. Wire contract v2 (normative; both runtimes must match the fixture byte-for-byte)

```
SSH_ORIGINAL_COMMAND = "csb-gate v2 ping"
                     | "csb-gate v2 <ticket> <hex(arg0)> [<hex(arg1)> ...]"      # >=1 arg, every arg non-empty, NUL-free
ticket   = <iat>-<exp>-<nonce32>-<reqhash64>-<mac64>      chars [0-9a-f-] only; iat/exp = decimal epoch seconds
nonce32  = 16 random bytes hex (fresh per ticket, CSPRNG)
reqhash  = sha256 hex of the approval id (or request id for read_without_approval)
mac      = HMAC-SHA256(key = unhex(ticket.key) [32 bytes], msg) as lowercase hex
msg      = "csb-ticket" LF "v2" LF alias LF hostkey_fp LF argvhex LF reqhash LF nonce LF iat LF exp      (LF-joined, no trailing LF)
argvhex  = hex args joined by one space, exactly as on the wire
hostkey_fp = sha256 hex of the ASCII string "<type> <base64>" of the target's pinned host key (AliasCfg.host_key; gate: hostkey_pub= file)
```
Gate verification order (first failure => `exit 126`, one syslog line without args/ticket): conf readable -> `v2` prefix (`v1` refused, incl. ping) -> charset -> ping branch (reply `csb-gate ok 2 <date +%s> <yes|no>`; `yes` = ticket.key readable; nothing else) -> ticket shape (5 fields, lengths, `exp-iat` in 1..60) -> key readable (else refuse) -> recompute MAC (alias, hostkey_fp from gate.conf `alias=`/`hostkey_pub=`) and compare -> `iat-skew <= now <= exp+skew` (gate clock) -> single-use: `mkdir $NONCE_DIR/<exp>-<nonce>` (fails => replay) -> GC (`<exp>` + 300 < now removed; >10000 entries => refuse) -> deny list (still applied) -> log -> `exec "$@"`.
MAC/nonce are verified BEFORE any nonce is stored (unauthenticated callers cannot fill the store). HMAC is computed in POSIX sh with `printf` + `sha256sum` only (ipad/opad via shell arithmetic); no openssl dependency. Test hooks: env `CSB_GATE_NOW`, `CSB_GATE_CONF`, `CSB_GATE_KEY`, `CSB_GATE_NONCE_DIR` are honoured ONLY when `CSB_GATE_TEST=1` and the gate was started without `SSH_CONNECTION`.
gate.conf gains: `alias=<name>`, `hostkey_pub=<path>` (default `/etc/ssh/ssh_host_ed25519_key.pub`), `skew=<s>`; `mode=enforce` now means **ticket required**; `mode=readonly` = ticket required AND read= match; `mode=open` is removed (gate refuses `mode=open`).
