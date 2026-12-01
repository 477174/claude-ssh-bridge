# HD-F contract / wiring requests

1. `tests/fakes/ports.py::FakeAuditSink` needs `segments()` (-> `[{"path","append_only","active"}]`) and `recent(event_types, since)`; doctor/status now call them. Until updated, `tests/unit/cli/test_doctor.py` & world-based tests using Status security fail. (WP-F tests subclass it locally.)
2. Wiring (WP-W):
   - `IdleMonitor(..., lock=<callable(reason)>)`: composite that does `vault.lock("idle")` + `SshAgent.stop()` + delete tmpfs credential (D). `check_interval_s` from env `CSB_TEST_CHECK_INTERVAL_S` (tests/e2e) else default 30.
   - `Status(..., vault=SecretVault, idle=idle, clock=clock, window_h=cfg.audit.security_window_h, pending_consents=<oauth store live pending count>)`.
   - `DoctorEnv(now=clock.now, pending_consents=..., extra=(gate_probe, tunnel_probe, vault_probe, ...))`; probes return `(name, "ok"|"warn"|"fail", detail)` tuples.
   - `FileAuditSink(...)`: `append_only_flag` is now a no-op (kept for signature); sealing is `csb service harden` (E). Segment layout: `audit.jsonl` then `audit.jsonl.<n>`; active = last by first seq. `segments()` uses a local FS_IOC_GETFLAGS ioctl (E's `adapters/fs_attrs.py` could replace it).
   - `StatusReport` gained `vault`, `idle`, `security` (WP-U renders: SECURITY block first, LOCKED badge, `idle: <e>/<l> min`).
3. Idle touches remain only in ExecuteCommand.execute/poll (WP-B file, unchanged); facade no longer touches.
