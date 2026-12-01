"""csb on|off|status|panic|serve (kill switch + daemon). Logic lives in application use cases via `Runtime.run_op`."""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Annotated, Any

import typer

from csb.application import secrets_admin
from csb.cli.cmd_auth import _finish, enrol_flow
from csb.cli.helpers import drift_list
from csb.cli.state import S, State
from csb.config.generators import connector
from csb.errors import BridgeLockedError, CsbError, PanicLockedError
from csb.messages import NO_VAULT_MSG


def _daemon_up(st: State) -> bool:
    return bool(st.rt.control_socket_path(st.store.state_dir()).exists())


def _is_tty() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty()


def _first_run(st: State, a: Any) -> str:
    """No vault yet, on a TTY: create it (same use case as `csb secrets encrypt`) and return the passphrase for the unlock."""
    st.info("No vault yet. The passphrase encrypts the bridge's SSH key, tunnel credential and TOTP secret on disk;\n"
            "it is asked on every `csb on`; there is no recovery.")
    pw: str = a.passphrase.prompt_new()
    res = secrets_admin.create_vault(a.vault, a.plaintext_secret_paths, pw)
    st.info("vault created; migrated: " + (", ".join(res.migrated) or "nothing"))
    if res.totp_discarded:
        st.info("legacy plaintext TOTP secret DISCARDED: enrol a new one below")
    return pw


def _totp_next(st: State, a: Any) -> None:
    """Builtin TOTP not confirmed after enabling: offer to enrol now (TTY, default yes) or print the next step."""
    if a.cfg.auth.provider != "builtin":
        return
    try:
        d = dict(st.run(st.rt.run_op(a, "status", None)) or {})
    except (CsbError, OSError):
        return
    au = d.get("auth") or {}
    if au.get("provider") != "builtin" or au.get("totp_confirmed") is not False:
        return
    try:
        yes = not st.json and _is_tty() and typer.confirm("Enrol the TOTP authenticator now (shows a QR code)?", default=True)
    except typer.Abort:  # input closed: the bridge is already enabled, just point at the next step
        yes = False
    if yes:
        _finish(st, enrol_flow(st, reset=bool(au.get("totp_enrolled")), code=None, show_secret=False))
    else:
        st.info("now run `csb auth totp enroll`")


def _public(st: State, cfg: Any) -> int | str | None:
    if cfg.tunnel.provider == "none":
        return None
    try:
        return st.run(st.rt.http_status(connector.url(cfg)))
    except Exception as e:  # noqa: BLE001 - reachability is informational
        return f"unreachable: {type(e).__name__}"


def register(app: typer.Typer) -> None:
    @app.command("on")
    def on(ctx: typer.Context, clear_panic: Annotated[bool, typer.Option("--clear-panic")] = False) -> None:
        """Enable the bridge (starts the service via the supervisor when no daemon runs)."""
        st = S(ctx)
        with st.guard():
            a = st.app()
            locked = a.state.view().panic_locked
            if st.store.read_state().get("tunnel_credential_destroyed"):  # H4: refuse before any prompt
                raise PanicLockedError("tunnel credential destroyed by panic; run `csb tunnel rotate-credential` first")
            if locked and not clear_panic:
                raise PanicLockedError("panic lock active; resume with `csb on --clear-panic`")
            if locked and not st.confirm("Clear the panic lock? (rotate the key first: `csb key rotate`)"):  # --yes never skips
                raise typer.Abort()
            vault = getattr(a, "vault", None)
            new_pw: str | None = None
            if vault is not None and not vault.exists():  # D1: nothing is enabled or started without a vault
                if st.json or not _is_tty():
                    raise BridgeLockedError(NO_VAULT_MSG)
                new_pw = _first_run(st, a)
            was_up = _daemon_up(st)
            started = False
            if not was_up:
                try:
                    st.run(a.service_admin().start())
                    started = True
                except (CsbError, KeyError, OSError) as e:
                    st.info(f"warning: service not started ({e}); run `csb service install` or `csb serve --start-enabled`")
            st.run(st.rt.unlock(a, lambda text: st.show_plan("Unlock", text), new_pw))  # H14: passphrase prompt (TTY only) when LOCKED
            data = st.run(st.rt.run_op(a, "on", {"clear_panic": clear_panic}))
            st.out({**dict(data or {}), "service_started": started}, "bridge enabled")
            _totp_next(st, a)

    @app.command("off")
    def off(ctx: typer.Context) -> None:
        """Disable the bridge (ingress cut)."""
        st = S(ctx)
        with st.guard():
            data = st.run(st.rt.run_op(st.app(), "off", None))
            st.out(dict(data or {}), "bridge disabled")

    @app.command("panic")
    def panic(ctx: typer.Context, yes: Annotated[bool, typer.Option("--yes")] = False,
              keep_tunnel_credential: Annotated[bool, typer.Option("--keep-tunnel-credential", help="drills: do not delete the credential copy")] = False) -> None:
        """off + lock + revoke key; prints revocation steps."""
        st = S(ctx)
        with st.guard():
            a = st.app()
            if not st.confirm("PANIC: disable, lock and revoke the bridge key?", assume_yes=yes or st.yes):
                raise typer.Abort()
            data = dict(st.run(st.rt.run_op(a, "panic", {"keep_tunnel_credential": True} if keep_tunnel_credential else None)) or {})
            steps = list(data.get("revocation_steps") or [])
            text = "PANIC done.\n" + "\n".join(f"- {x}" for x in steps) + "".join(f"\nwarning: {w}" for w in data.get("warnings") or [])
            st.out(data, text)

    @app.command("status")
    def status(ctx: typer.Context) -> None:
        """State, tunnel, public reachability, pending, audit head, drift."""
        st = S(ctx)
        with st.guard():
            a = st.app()
            d: dict[str, Any] = {"daemon": _daemon_up(st), **dict(st.run(st.rt.run_op(a, "status", None)) or {})}
            d["drift"] = drift_list(st, a.cfg)
            d["public_status"] = _public(st, a.cfg)
            st.out(d, "\n".join(f"{k}: {v}" for k, v in d.items()), kind="status")

    @app.command("serve")
    def serve(ctx: typer.Context, start_enabled: Annotated[bool, typer.Option("--start-enabled")] = False,
              allow_uid: Annotated[list[int] | None, typer.Option("--allow-uid", help="uid allowed on the control socket (repeatable; default: current uid and 0)")] = None,
              config: Annotated[Path | None, typer.Option("--config", help="(service unit passes it here)")] = None) -> None:
        """Foreground server (used by the service unit). Stays locked after panic."""
        st = S(ctx)
        if config is not None:
            st.reset(config)
        with st.guard():
            st.run(st.rt.serve(st.config, start_enabled, set(allow_uid) if allow_uid else None))
