# Contract Amendment 10 (guided setup wizard `csb setup`)

Signature/type-only; no logic in frozen files. Frozen hashes re-recorded. Design: [STUDY-SETUP.md](STUDY-SETUP.md).

| # | Change | File |
|---|---|---|
| a | Value types `StepState`, `SetupOptions`, `SetupContext`, `CloudflaredInfo`, `PendingConsent`, `HostKeyCheck`; `SetupStatus` literal. | ports.py |
| b | Protocols `SetupStep` (detect/run/verify), `SetupPrompter`, `HostProbe` (read-only detectors), `HostProvisioner` (privileged idempotent mutations), `DaemonControl` (control-socket client incl. first-run `start_unlocked`). | ports.py |
| c | Events `SetupStepCompleted(step, changed, duration_ms)`, `SetupStepFailed(step, code, message)`; added to `ALL_EVENTS` (32 -> 34). Never carry secrets. | events.py |
| d | `SetupBlockedError` (`setup_blocked`, exit 70; details `step`, `fix_hint`). | errors.py |
| e | `config/schema.py` unchanged (wizard state is detected, not stored). | - |
| f | Frozen hashes re-recorded. | tests/architecture/frozen_hashes.json |

Consequences (owned by WPs, not this commit):
* `tests/architecture/test_events.py::test_all_events_parsed` expects 32 -> 34; `test_every_event_has_producer_and_consumer` is red until WP-A (producer) and WP-A's audit subscriber (consumer) land.
* Fakes for the new ports go in `tests/fakes/setup.py` (WP-A).
* `DaemonControl.start_unlocked` MUST be implemented over the use case from `feat/on-first-run` (vault creation on first `csb on`); reconcile names when that branch lands (STUDY-SETUP §11).
