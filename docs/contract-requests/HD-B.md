# HD-B contract requests / wiring (WP-B)

## Contract requests
1. `ApprovalRequest.reason: str | None = None` (ports.py): the elicitation text should show the reason (STUDY §2); `ExecuteCommand` now passes it to `RequestApproval.open` (stored in `Entry.reason`) but the channel port cannot carry it.
2. ssh + agent: Amendment 8 says `IdentitiesOnly=yes` + no `IdentityFile`; with that OpenSSH offers NO agent keys. `OpenSshExecutor` therefore sends `-o IdentityAgent=<sock> -o IdentitiesOnly=no` and env `SSH_AUTH_SOCK` (private agent holds only the bridge key). The generated ssh config fragment (`config/generators`, not WP-B) must NOT contain `IdentityFile` (else a key file is still tried): owner of generators to drop it.
3. `tests/integration/test_mcp_elicitation.py::test_render_message_exact` (not WP-B-owned) must be updated: message gained `approval id:`, `Approve on the host: csb approve <id>`, acknowledgement line.
4. `tests/unit/application/world.py` (not owned) works unchanged (channel named `cli`, default `grant_channels=("cli",)`); W should pass `grant_channels=cfg.approval.grant_channels`, `allow_inline=lambda a: cfg.aliases[a].allow_inline_approval`.

## Wiring (WP-W)
- `VaultTicketMinter(vault, cfg.aliases, cfg.ticket, clock)` -> `ExecuteCommand(minter=..., agent_sock=lambda: agent.socket_path)`; `OpenSshExecutor(..., agent_sock=lambda: agent.socket_path)` (probe needs it).
- `RequestApproval(..., grant_channels=cfg.approval.grant_channels, allow_inline=...)`.
- `Panic` calls `minter.destroy()` (= `vault.lock("panic")`; ciphertext stays, `rotate` per alias recovers). Producers: `TicketIssued` + `InlineApprovalIgnored` here; `TicketKeyRotated` is produced by TargetAdmin/Panic (not WP-B).
- Result dict gains `redacted: bool`; `ExecuteCommand` without `minter` sends no ticket => executor refuses (fail closed).
