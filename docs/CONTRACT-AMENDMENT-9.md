# Contract Amendment 9 (hardening integration: requests from HD-A..K resolved)

Signature/default-only; no logic in frozen files. Frozen hashes re-recorded.

| # | Change | File |
|---|---|---|
| a | `ApprovalRequest.reason: str \| None = None` (channel text shows the reason). | ports.py |
| b | `TicketMinter.rotate(alias, key: str \| None = None)`: a given 64-hex key is installed as-is. `TargetAdmin` now rotates target first (push), then local, so a declined/failed push leaves the bridge key unchanged. | ports.py |
| c | `AccessDenied.suppressed: int = 0` (aggregated rate-suppressed 401s). | events.py |
| e | `ApprovalCfg.max_failures` (3) / `failure_lockout_s` (300): the F6 approval-failure budget (was a module constant) is configurable; defaults unchanged. | config/schema.py |
| d | `ServiceCfg(mdwe: bool = True)` as `Config.service` (systemd MemoryDenyWriteExecute). | config/schema.py |

Not frozen but resolved with it: gate conf generator emits `alias=`/`skew=` and rejects `open`; generated ssh_config has no `IdentityFile` (`IdentitiesOnly no`, `IdentityAgent none`; the executor overrides `IdentityAgent` with the private agent socket); `csbu` script entry; fakes (`FakeAuditSink.segments/recent`, `FakeTargetInstaller` ticket_key/rotate/prune, `FakeTicketMinter.rotate(key)`, `oauth_fake` `clients` op).
