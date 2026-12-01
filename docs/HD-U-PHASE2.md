# WP-U phase 2 (run after A–F merge, before W)
Mechanical sweep, no logic changes. Registered kinds (`csb.cli.ui.RENDERERS`): `status`, `doctor`, `sessions`, `clients`, `approval`, `pending`.
1. `cmd_bridge.py` status: `st.out(data, text, kind="status")`; data keys read by `render_status`: enabled, panic_locked, locked, key_revoked, uptime_s, idle_elapsed_s, idle_limit_s, last_call{ts}, tunnel{provider,hostname,version,min_version,connector_up,process_running,credential}, auth{provider,totp_confirmed,lockout_until}, sessions{count,newest,expiring_soon}, pending_approvals[{id,alias,host,expires_at,argv}], security{window,events{name:count}}, egress{current,aliases{alias:bool}}. WP-F `application/status.py` must emit those (or adapt in the cmd).
2. `cmd_sessions.py`: `kind="sessions"` / `kind="clients"` (lists or {sessions|clients:[...]}); `cmd_approval.py`: `kind="pending"` (list) and `kind="approval"` (single dict with id,alias,host,user,class,reason,argv,caller,ip,expires_at); interactive approve preview: `ui.RENDERERS["approval"](st.view(), d, st.now())` before `st.confirm`.
3. `csb on`/unlock passphrase panel: use `st.show_plan("Unlock", text)` (stderr) before prompt (cmd_bridge, owned by D/K).
4. Remaining cmd_*.py: replace `st.out(data, text)` by `kind=` only where a renderer exists; others keep text (rendered via render_generic).
5. Replace direct `typer.echo(plan, err=True)` plan prints (helpers.ensure_service_user, target install) by `st.show_plan`.
6. WP-B elicitation: `from csb.cli.ui.render_approvals import plain_request_text`.
7. Run `UPDATE_SNAPSHOTS=1 pytest tests/unit/ui`, review snapshot diffs, commit them (snapshots are not yet generated: first run creates + skips).
