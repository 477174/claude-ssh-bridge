# ST-B contract requests
No frozen-contract change needed. Notes:
1. `CloudflaredInfo.zones` is ordered (cert zone first); ambiguity = `len(zones) > 1` (also `SystemHostProbe.zone_ambiguous()`).
2. `create_tunnel` returns credentials in a root-only staging dir `/run/csb-cred-*/`; `copy_tunnel_credentials` shreds it after copy (staging only; other sources untouched).
3. `PendingConsent.ip` is always None: control op `consents` does not expose client IP (STUDY §11.3) - non-frozen op addition (composition) needed.
4. `SocketDaemonControl.start_unlocked`: vault-creation op of feat/on-first-run was NOT on the remote; `daemon_control.FIRST_RUN_OP=None` is the seam (existing vault => `unlock`; none => SetupBlockedError).
5. cli cannot import adapters: composition must expose SystemHostProbe/SystemHostProvisioner/SocketDaemonControl (WP-C does).
