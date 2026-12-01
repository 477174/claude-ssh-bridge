# HD-C contract/wiring requests

1. **composition.py (WP-W)**: add control ops (shape = `dataclasses.asdict(ClientRow)` with datetimes as ISO str or null):
   * `clients` -> `[ {client_id, client_name, kind, created_at, last_grant_at, grants, stale} ]` from `OAuthServiceImpl.list_clients()` (used by `csb clients`, `csb sessions`).
   * `revoke_stale` -> `{"removed": await svc.revoke_stale_clients(actor=...)}`.
   * add both to `_LOCAL_OAUTH`; `sessions` op unchanged. `OAuthServiceImpl.list_clients/revoke_stale_clients` are NOT on the frozen `OAuthService` port (only on the impl).
   * `build_app(..., trust_cf_connecting_ip=cfg.audit.trust_cf_connecting_ip, tunnel_provider=cfg.tunnel.provider)`.
   * `TotpFileVerifier(path, owner=..., vault=<SecretVault>)`; control-op errors `BridgeLockedError` must surface as code 27.
   * Serve GC interval 3600 -> 300 s (WP-F/W).
2. **Behaviour note (no port change)**: `OAuthStore.delete_client` now cascades to the client's txns + unconsumed codes (fake, sqlite, contract suite). Port docstring "does NOT revoke grants" still true.
3. **Event note**: `AccessDenied` has no counter field; suppressed unauthenticated-401 lines are logged (`csb.mcp` WARNING) with the next audited line instead. If an audited aggregate is wanted: add `suppressed: int = 0` to `AccessDenied` (frozen events).
4. Existing tests possibly impacted (not owned): `tests/unit/cli/oauth_fake.py` needs a `clients` op for `csb sessions` tests.
