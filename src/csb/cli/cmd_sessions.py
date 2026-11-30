"""csb sessions | revoke | consent (builtin OAuth)."""
from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Any
from urllib.parse import urlparse

import typer

from csb.cli.cmd_auth import ACTOR, oauth
from csb.cli.state import S
from csb.errors import ConfigError


def _ts(d: Any) -> str | None:
    return d.isoformat() if d else None


def _age(d: datetime) -> str:
    s = int((datetime.now(UTC) - (d if d.tzinfo else d.replace(tzinfo=UTC))).total_seconds())
    return f"{s}s" if s < 120 else f"{s // 60}m"


def _session(v: Any) -> dict[str, Any]:
    g = v.grant
    return {"grant_id": g.grant_id, "client_id": g.client_id, "client_name": v.client_name, "client_kind": v.client_kind,
            "created_at": _ts(g.created_at), "last_used_at": _ts(g.last_used_at), "expires_at": _ts(g.expires_at),
            "revoked_at": _ts(g.revoked_at)}


def _pending(t: Any, *, with_code: bool) -> dict[str, Any]:
    d = {"txn": t.txn_id[:8], "client_id": t.client_id, "redirect_host": urlparse(t.redirect_uri).hostname,
         "created_at": _ts(t.created_at), "expires_at": _ts(t.expires_at), "totp_ok": t.totp_ok}
    if with_code:
        d["code"] = t.consent_code
    return d


def register(app: typer.Typer) -> None:
    @app.command("sessions")
    def sessions(ctx: typer.Context) -> None:
        """Connector sessions (grants) and pending consents."""
        st = S(ctx)
        with st.guard():
            svc = oauth(st)
            rows = [_session(v) for v in st.run(svc.list_sessions())]
            pend = [_pending(t, with_code=False) for t in st.run(svc.pending_consents())]
            text = st.table([(r["grant_id"][:8], r["client_name"], r["created_at"] or "-", r["last_used_at"] or "never", r["expires_at"] or "-")
                             for r in rows], ("ID", "CLIENT", "CREATED", "LAST USED", "EXPIRES")) if rows else "no sessions"
            if pend:
                text += "\npending consents: " + str(len(pend)) + " (csb consent)"
            st.out({"sessions": rows, "pending_consents": pend}, text)

    @app.command("revoke")
    def revoke(ctx: typer.Context, kind: Annotated[str, typer.Argument(help="client <id> | grant <id> | all")],
               target: Annotated[str | None, typer.Argument()] = None,
               yes: Annotated[bool, typer.Option("--yes")] = False) -> None:
        """Revoke sessions: `revoke all`, `revoke client <id>`, `revoke grant <id|prefix>`."""
        st = S(ctx)
        with st.guard():
            if kind == "all" and target is None:
                what = "ALL sessions"
                tgt = "all"
            elif kind in ("client", "grant") and target:
                what, tgt = f"{kind} {target}", target
            else:
                raise ConfigError("usage: csb revoke all | client <id> | grant <id>")
            if tgt == "all" and kind != "all":
                raise ConfigError("use `csb revoke all`")
            if not st.confirm(f"Revoke {what}?", assume_yes=yes or st.yes):
                raise typer.Abort()
            n = st.run(oauth(st).revoke(tgt, actor=ACTOR))
            st.out({"revoked": n}, f"revoked {n} session(s)")

    @app.command("consent")
    def consent(ctx: typer.Context, code: Annotated[str | None, typer.Argument()] = None,
                deny: Annotated[bool, typer.Option("--deny", help="reject the pending request")] = False,
                show_code: Annotated[bool, typer.Option("--show-code", help="include codes in --json list")] = False) -> None:
        """No code: list pending consents. With code (dash optional, case-insensitive): approve (or --deny)."""
        st = S(ctx)
        with st.guard():
            svc = oauth(st)
            if code is None:
                if deny:
                    raise ConfigError("--deny needs a code")
                items = list(st.run(svc.pending_consents()))
                rows = [_pending(t, with_code=not st.json or show_code) for t in items]
                text = "\n".join(f'{r["code"]}  {r["client_id"]}  redirect={r["redirect_host"]}  age={_age(t.created_at)}'
                                 for r, t in zip(rows, items, strict=True)) or "no pending consents"
                st.out(rows, text)
                return
            if deny:
                data = st.run(st.rt.run_op(st.app(), "consent", {"code": code, "deny": True}))
                st.out({"denied": True, **(data if isinstance(data, dict) else {})}, "denied")
                return
            txn = st.run(svc.approve_consent(code, actor=ACTOR))
            st.out({"approved": True, "client_id": txn.client_id}, f"approved consent for {txn.client_id}")
