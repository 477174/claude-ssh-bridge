# Contract Amendment 6 (builtin OAuth, consent denial)

| # | Change | File |
|---|---|---|
| a | `OAuthService.deny_consent(code, *, actor) -> AuthTxn`: finds the pending txn like `approve_consent` (ConsentNotFoundError), atomically sets `consent="denied"` and clears `consent_code`, publishes `ConsentDenied`. | ports.py, oauth_service.py |
| b | `ConsentState` += `"denied"`; `LoginStatus` += `"denied"` (`LoginResult.redirect_url` = `redirect_uri?error=access_denied&state=..&iss=..`). submit_login/poll_login/_mint on a denied txn return it; GET /login shows 403 "denied"; /login and /login/wait answer 302 to that redirect. | ports.py, oauth_service.py, adapters/oauth_login.py |
| c | Event `ConsentDenied(client_id, actor)`: no code in payload; producer = OAuthServiceImpl; consumer = audit (subscribers.wire). `ALL_EVENTS` += ConsentDenied. Approval keeps publishing `AuthorizationGranted(consent="cli")`. | events.py, subscribers.py |
| d | Control op `consent_deny` uses `deny_consent` (no direct store access). | composition.py |
| e | Doctor: `build_env` sets `oauth=rt.oauth_doctor(app)`; `OAuthProbe` += optional `lockout_problems`, `stale_session_problems` (WARN: active lockout; sessions older than 80% of session_max_age_days). `csb tunnel setup` skips Access provisioning when auth.provider=builtin. | doctor.py, composition.py, cmd_doctor.py, cmd_tunnel.py |
| f | Frozen hashes re-recorded. | frozen_hashes.json |
