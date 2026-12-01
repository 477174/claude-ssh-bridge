"""csb sessions | revoke | consent (builtin OAuth)."""
from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Any

import typer

from csb.cli.cmd_auth import op
from csb.cli.state import S
from csb.errors import ConfigError


def _age(iso: str) -> str:
    d = datetime.fromisoformat(iso)
    sec = int((datetime.now(UTC) - (d if d.tzinfo else d.replace(tzinfo=UTC))).total_seconds())
    return f"{sec}s" if sec < 120 else f"{sec // 60}m"


def _pending(t: dict[str, Any], *, with_code: bool) -> dict[str, Any]:
    return {k: v for k, v in t.items() if with_code or k != "code"}


def register(app: typer.Typer) -> None:
    @app.command("sessions")
    def sessions(ctx: typer.Context) -> None:
        """Connector sessions (grants) and pending consents."""
        st = S(ctx)
        with st.guard():
            rows = [r for r in op(st, "sessions") if not r.get("revoked_at")]
            pend = [_pending(t, with_code=False) for t in op(st, "consents")]
            clients = [c for c in op(st, "clients", {}) if not c["grants"]]  # H12: registered clients without any grant (kind=client, grants=0)
            text = st.table([(r["grant_id"][:8], r["client_name"], r["created_at"] or "-", r["last_used_at"] or "never", r["expires_at"] or "-")
                             for r in rows], ("ID", "CLIENT", "CREATED", "LAST USED", "EXPIRES")) if rows else "no sessions"
            if clients:
                text += "\n" + st.table([(c["client_id"][:8], c["client_name"], "client", c["created_at"] or "-", "0") for c in clients],
                                        ("ID", "CLIENT", "KIND", "CREATED", "GRANTS"))
            if pend:
                text += "\npending consents: " + str(len(pend)) + " (csb consent)"
            st.out({"sessions": rows, "pending_consents": pend, "clients": clients}, text, kind=None if pend or clients else "sessions")

    @app.command("clients")
    def clients(ctx: typer.Context, stale: Annotated[bool, typer.Option("--stale", help="only clients with no grant ever and older than 1 h")] = False) -> None:
        """Registered OAuth clients (id, name, kind, created, last grant, grants)."""
        st = S(ctx)
        with st.guard():
            rows = [c for c in op(st, "clients", {}) if not stale or c["stale"]]
            text = st.table([(c["client_id"][:8], c["client_name"], c["kind"], c["created_at"] or "-", c["last_grant_at"] or "never",
                              str(c["grants"]), "stale" if c["stale"] else "") for c in rows],
                            ("ID", "CLIENT", "KIND", "CREATED", "LAST GRANT", "GRANTS", "")) if rows else "no clients"
            st.out({"clients": rows}, text, kind="clients")

    @app.command("revoke")
    def revoke(ctx: typer.Context, kind: Annotated[str, typer.Argument(help="client <id> | client --stale | grant <id> | all")],
               target: Annotated[str | None, typer.Argument()] = None,
               yes: Annotated[bool, typer.Option("--yes")] = False,
               stale: Annotated[bool, typer.Option("--stale", help="with `client`: remove every stale client")] = False) -> None:
        """Revoke sessions: `revoke all`, `revoke client <id>` (deletes the registration), `revoke client --stale --yes`, `revoke grant <id|prefix>`."""
        st = S(ctx)
        with st.guard():
            if kind == "client" and stale and target is None:
                if not st.confirm("Remove ALL stale clients (no grant ever, older than 1 h)?", assume_yes=yes or st.yes):
                    raise typer.Abort()
                n = op(st, "revoke_stale", {})["removed"]
                st.out({"removed": n}, f"removed {n} stale client(s)")
                return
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
            n = op(st, "revoke", {"target": tgt})["revoked"]
            st.out({"revoked": n}, f"revoked {n} session(s)")

    @app.command("consent")
    def consent(ctx: typer.Context, code: Annotated[str | None, typer.Argument()] = None,
                deny: Annotated[bool, typer.Option("--deny", help="reject the pending request")] = False,
                show_code: Annotated[bool, typer.Option("--show-code", help="include codes in --json list")] = False) -> None:
        """No code: list pending consents. With code (dash optional, case-insensitive): approve (or --deny)."""
        st = S(ctx)
        with st.guard():
            if code is None:
                if deny:
                    raise ConfigError("--deny needs a code")
                items = op(st, "consents")
                rows = [_pending(t, with_code=not st.json or show_code) for t in items]
                text = "\n".join(f'{t["code"]}  {t["client_name"]}  redirect={t["redirect_host"]}  age={_age(t["created_at"])}'
                                 for t in items) or "no pending consents"
                st.out(rows, text)
                return
            if deny:  # control op `consent_deny`; never fall back to `consent` (that approves)
                op(st, "consent_deny", {"code": code})
                st.out({"denied": True}, "denied")
                return
            data = op(st, "consent", {"code": code})
            st.out({"approved": True, **data}, f"approved consent for {data.get('client_id')}")
