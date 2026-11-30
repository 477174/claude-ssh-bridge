# OA-WP5 contract requests
1. `OAuthService.deny_consent(code, *, actor) -> AuthTxn` + `ConsentState` "denied" (+ a `ConsentDenied` audit event). Today `consent_deny` control op just deletes the pending txn via the store (login page shows "expired", no audit event).
