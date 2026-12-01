# Contract Amendment 11 (setup wizard integration: ST-A / ST-B requests resolved)

Signature/default-only in frozen files; no logic. Frozen hashes re-recorded (ports.py). Design: [STUDY-SETUP.md](STUDY-SETUP.md), integration: [SETUP-WIZARD-INTEGRATION.md](SETUP-WIZARD-INTEGRATION.md).

| # | Change | File |
|---|---|---|
| a | `ConfigState` value type + `SetupHost` Protocol (application detector port of WP-A promoted to a real port; adapter `SystemSetupHost` in adapters/host_probe.py). `application/setup_steps/base.py` re-exports both. | ports.py |
| b | `SetupPrompter.secret(prompt, why)` (single hidden entry, TTY only) and `SetupPrompter.notice(title, lines)` (non-blocking info panel, never prompts/fails). | ports.py |
| c | `AuthTxn.remote_addr: str \| None = None`; `OAuthService.begin_authorization(..., remote_addr: str \| None = None)`. Filled with the H7-resolved IP (`REMOTE_ADDR_KEY`) from `/authorize`; copied into `ConsentRequested.remote_addr` (field already existed); exposed by control op `consents` (`remote_addr`) => `PendingConsent.ip`. Stored in the txn JSON blob (no schema migration). | ports.py |
| d | No port change: vault creation is the application use case `application/secrets_admin.create_vault/migrate` (used by `csb on`, `csb secrets encrypt`, wizard). `DaemonControl.start_unlocked` docstring now authoritative (create when absent, else unlock). | - |
| e | Accepted `needs` deviations of WP-A: `config` needs `hostkeys`; `keys` needs `daemon`+`config`; `targets` needs `keys`. | application/setup_steps |

Non-frozen additions: control op `keys_ensure` (root only; `{"check": bool}` -> `{"complete", "ssh_key", "ticket_missing"}`; bridge key + ticket keys generated inside the unlocked daemon, vault only).
