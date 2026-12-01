# WP-K notes / requests
No frozen-file edits needed.
Layering: `cli/*` may not import `csb.adapters.*` (test_layering). So `passphrase.prompt_unlock()` is NOT imported by cmd_bridge (WP-D); use `app.passphrase` (module `csb.adapters.passphrase`, exposes `prompt_unlock()`, `prompt_new()`) and `csb.adapters.control_socket.unlock_request` via Runtime.
Deviation: UnlockFailed is published by `UnlockService` (rate limit lives there); BridgeUnlocked/BridgeLocked by the vault through its `emit(Event)` sync hook (W: `emit=lambda e: loop.create_task(bus.publish(e))` or a thread-safe equivalent), so direct `vault.lock('panic'|'idle')` still emits.
