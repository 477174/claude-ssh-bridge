None.

Notes (non-blocking): STUDY §4 limits `csb.domain` imports to stdlib + events/errors, so domain defines structural Protocols (`PolicyLike`, `AliasLike`, `RecordLike`) matching `PolicyCfg`/`AliasCfg`/`AuditRecord`, and `verify_chain` returns `csb.domain.audit_chain.ChainReport` (fields identical to `ports.AuditVerifyReport`; WP5/WP6 may convert). Extra pure helpers: `domain.egress.egress_allowed`, `domain.idle.idle_expired`. Schema lacks `bridge.idle_auto_off_minutes`, per-alias `allow_any_source`, `read_without_approval` — needs a schema change by the owner.
