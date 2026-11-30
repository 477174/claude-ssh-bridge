# OA-WP1 contract notes (no frozen-file edit required to merge)

1. Domain cannot import `csb.ports`/`config.schema`: `lockout`/`token_lifecycle` are duck-typed over `ports.LockoutState/Grant/TokenRecord` (via `dataclasses.replace`); `totp.DIGITS=6`/`PERIOD_S=30` mirror `schema.TOTP_DIGITS/TOTP_PERIOD_S`; `token_lifecycle.RotateOutcome` mirrors `ports.RotateOutcome`. Suggest a test asserting the mirrors are equal (WP5/arch owner) and that the forbidden-literal guard tolerates these.
2. Decision (2): `refresh_reuse_grace_s` default 0 in frozen schema → needs **10** (schema.py edit, Amendment 4). `refresh_decision` already treats `used_at == now` with grace 0 as `reuse_in_grace`.
3. Decision (4): `TotpFileVerifier(path, *, owner=(uid, gid)|None)` chowns the file when euid==0. WP5/WP6 pass service-user uid/gid (resolve via `ServiceUserManager`); no port change.
4. `TotpFileVerifier` persists extra optional JSON keys `label`,`account` (so `show_enrolment` returns the real otpauth URI). `TotpVerifier.show_enrolment()` has no label/account args, hence this.
5. Consent codes: `consent.normalize` = upper-case, no `-`/whitespace (hash this form); `new_code()` returns `XXXX-XXXX`.
6. `HttpClientMetadataFetcher` caller (WP5) must build the httpx client without `follow_redirects` and pass `redirect_ok=lambda u: redirect_allowed(u, cfg.allowed_redirect_uris, allow_loopback=...)`.
