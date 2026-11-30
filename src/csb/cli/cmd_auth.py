"""csb auth totp enroll|confirm|reset|show-uri, csb auth unlock (builtin OAuth). Secrets are shown once, never in --json unless --show-secret."""
from __future__ import annotations

import io
from typing import Annotated, Any

import typer

from csb.cli.state import S, State
from csb.errors import ConfigError, CsbError

ACTOR = "cli"
CODE_TRIES = 3
auth_app = typer.Typer(help="Builtin OAuth: TOTP enrolment, lockout", no_args_is_help=True)
totp_app = typer.Typer(help="TOTP enrolment", no_args_is_help=True)


def oauth(st: State) -> Any:
    """OAuthService via the runtime seam (control socket if the daemon runs, local store otherwise)."""
    return st.rt.oauth_service(st.config)  # type: ignore[attr-defined]


def qr_text(uri: str) -> str:
    import segno
    buf = io.StringIO()
    segno.make(uri).terminal(out=buf, compact=True)
    return buf.getvalue()


def show_enrolment(enrol: Any) -> None:
    """Human output only (stdout). Printed once."""
    typer.echo(qr_text(enrol.otpauth_uri))
    typer.echo(f"URI:    {enrol.otpauth_uri}")
    typer.echo(f"Secret: {enrol.secret_b32}")
    typer.echo("Scan the QR code (or enter the secret) in your authenticator app. This is shown once.")


def ask_confirm(st: State, svc: Any, code: str | None) -> bool:
    """Confirm enrolment with a current 6-digit code (prompt up to CODE_TRIES times when `code` is None)."""
    tries = [code] if code is not None else [None] * CODE_TRIES
    for c in tries:
        val = (c if c is not None else typer.prompt("Current 6-digit code from your app", hide_input=False)).strip().replace(" ", "")
        if st.run(svc.totp_confirm(val)):
            return True
        typer.echo("code did not match", err=True)
    return False


def enrol_flow(st: State, *, reset: bool, code: str | None, show_secret: bool) -> dict[str, Any]:
    svc = oauth(st)
    enrol = st.run(svc.totp_enrol(reset=reset, actor=ACTOR))
    data: dict[str, Any] = {"enrolled": True, "confirmed": False, "reset": reset}
    if st.json:
        if show_secret:
            data |= {"secret_b32": enrol.secret_b32, "otpauth_uri": enrol.otpauth_uri}
        if code is not None:
            data["confirmed"] = bool(st.run(svc.totp_confirm(code.strip())))
        return data
    show_enrolment(enrol)
    data["confirmed"] = ask_confirm(st, svc, code)
    return data


def _finish(st: State, data: dict[str, Any]) -> None:
    if data["confirmed"]:
        st.out(data, "TOTP enrolment confirmed")
        return
    st.out(data, "TOTP enrolment NOT confirmed. Re-show with `csb auth totp show-uri`, then `csb auth totp confirm <code>`.")
    if not st.json:
        raise typer.Exit(2)


@totp_app.command("enroll")
def enroll(ctx: typer.Context, code: Annotated[str | None, typer.Option("--code", help="confirm with this code (non-interactive)")] = None,
           show_secret: Annotated[bool, typer.Option("--show-secret", help="include secret/URI in --json output")] = False) -> None:
    """Generate the TOTP secret, show QR/URI/secret once, confirm with a first code."""
    st = S(ctx)
    with st.guard():
        _finish(st, enrol_flow(st, reset=False, code=code, show_secret=show_secret))


@totp_app.command("reset")
def reset(ctx: typer.Context, code: Annotated[str | None, typer.Option("--code")] = None,
          show_secret: Annotated[bool, typer.Option("--show-secret")] = False,
          yes: Annotated[bool, typer.Option("--yes")] = False) -> None:
    """New secret; REVOKES ALL SESSIONS and clears lockouts."""
    st = S(ctx)
    with st.guard():
        if not st.confirm("Reset TOTP? ALL sessions will be revoked and the old authenticator entry stops working.", assume_yes=yes or st.yes):
            raise typer.Abort()
        _finish(st, enrol_flow(st, reset=True, code=code, show_secret=show_secret))


@totp_app.command("confirm")
def confirm(ctx: typer.Context, code: Annotated[str | None, typer.Argument()] = None) -> None:
    """Confirm a pending enrolment with a current code."""
    st = S(ctx)
    with st.guard():
        svc = oauth(st)
        if code is None and st.json:
            raise ConfigError("code argument required with --json")
        ok = st.run(svc.totp_confirm(code.strip())) if code is not None else ask_confirm(st, svc, None)
        _finish(st, {"enrolled": True, "confirmed": bool(ok)})


@totp_app.command("show-uri")
def show_uri(ctx: typer.Context, show_secret: Annotated[bool, typer.Option("--show-secret")] = False,
             yes: Annotated[bool, typer.Option("--yes")] = False) -> None:
    """Re-show the enrolment while unconfirmed (exit 2 once confirmed). Needs confirmation; --json needs --yes and --show-secret."""
    st = S(ctx)
    with st.guard():
        ok = yes or st.yes
        if st.json and not (ok and show_secret):
            raise ConfigError("show-uri with --json requires --yes and --show-secret")
        if not st.json and not st.confirm("Print the TOTP secret on this terminal?", assume_yes=ok):
            raise typer.Abort()
        res = st.run(st.rt.run_op(st.app(), "totp_show", None))
        enrol = type("E", (), {"otpauth_uri": res["otpauth_uri"], "secret_b32": res["secret_b32"]})()
        if st.json:
            st.out({"otpauth_uri": enrol.otpauth_uri, "secret_b32": enrol.secret_b32})
        else:
            show_enrolment(enrol)


@auth_app.command("unlock")
def unlock(ctx: typer.Context) -> None:
    """Clear login lockouts."""
    st = S(ctx)
    with st.guard():
        st.run(oauth(st).unlock())
        st.out({"unlocked": True}, "lockouts cleared")


def register(app: typer.Typer) -> None:
    auth_app.add_typer(totp_app, name="totp")
    app.add_typer(auth_app, name="auth")


__all__ = ["CsbError", "register"]
