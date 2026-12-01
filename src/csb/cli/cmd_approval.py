"""csb approve|deny|pending|logs|audit verify."""
from __future__ import annotations

import re
import time
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

import typer

from csb.cli import ui
from csb.cli.helpers import check_prefix
from csb.cli.state import S, State
from csb.errors import ApprovalNotFoundError, AuditTamperedError, ConfigError
from csb.ports import AuditRecord

audit_app = typer.Typer(help="Audit log integrity", no_args_is_help=True)
_DUR = re.compile(r"^(\d+)([smhd])$")
_UNIT = {"s": 1, "m": 60, "h": 3600, "d": 86400}
FOLLOW_POLL_S = 1.0
WAIT_POLL_S = 1.0


async def _pending(st: State) -> list[dict[str, Any]]:
    """Needs the running server (run_op raises CsbError otherwise)."""
    return list(await st.rt.run_op(st.app(), "pending", None) or [])


def _fmt(p: dict[str, Any]) -> str:
    return f'{p["approval_id"][:8]}  {p["alias"]}  expires {p["expires_at"]}\n    argv: {p["argv"]!r}'


def _view(st: State, p: dict[str, Any]) -> dict[str, Any]:
    """UI shape of a pending item (id, host/user of the alias)."""
    a = st.app().cfg.aliases.get(str(p.get("alias")))
    return {**p, "id": p["approval_id"], **({"host": a.host, "user": a.user} if a else {})}


def _decide(ctx: typer.Context, op: str, prefix: str, yes: bool) -> None:
    st = S(ctx)
    with st.guard():
        check_prefix(prefix)
        items = [p for p in st.run(_pending(st)) if str(p["approval_id"]).startswith(prefix)]
        if len(items) != 1:
            raise ApprovalNotFoundError("no unique pending approval for prefix")
        if st.json or st.quiet:
            typer.echo(_fmt(items[0]), err=True)
        else:
            ui.RENDERERS["approval"](st.view(), _view(st, items[0]), st.now())
        if not st.confirm(f"{op} this request?", assume_yes=yes or st.yes):
            raise typer.Abort()
        data = st.run(st.rt.run_op(st.app(), op, {"id": items[0]["approval_id"]}))
        st.out(data, f"{'approved' if op == 'approve' else 'denied'} {items[0]['approval_id']}")


def _since(raw: str) -> datetime:
    m = _DUR.match(raw)
    if m:
        return datetime.now(UTC) - timedelta(seconds=int(m[1]) * _UNIT[m[2]])
    try:
        d = datetime.fromisoformat(raw)
    except ValueError as e:
        raise ConfigError(f"--since must be like 10m/2h/1d or ISO-8601: {raw}") from e
    return d if d.tzinfo else d.replace(tzinfo=UTC)


def _rec(r: AuditRecord) -> dict[str, Any]:
    return {"seq": r.seq, "ts": r.ts.isoformat(), "event_type": r.event_type, "payload": dict(r.payload), "hash": r.hash}


def _line(r: dict[str, Any]) -> str:
    return f'{r["seq"]} {r["ts"]} {r["event_type"]} {r["payload"]}'


@audit_app.command("verify")
def verify(ctx: typer.Context) -> None:
    st = S(ctx)
    with st.guard():
        rep = st.run(st.app().audit.verify())
        if not rep.ok:
            raise AuditTamperedError(f"audit chain broken at seq {rep.first_bad_seq}", first_bad_seq=rep.first_bad_seq)
        arch: list[tuple[str, int | None]] = getattr(st.app().audit, "archived", list)()
        note = "".join(f"\narchived, known fork at seq {q}: {n}" for n, q in arch)
        st.out({"ok": True, "records": rep.records, "archived": [{"file": n, "fork_seq": q} for n, q in arch]},
               f"audit OK ({rep.records} records){note}")


def register(app: typer.Typer) -> None:
    app.add_typer(audit_app, name="audit")

    @app.command("pending")
    def pending(ctx: typer.Context, wait: Annotated[bool, typer.Option("--wait")] = False,
                timeout: Annotated[int, typer.Option("--timeout", help="seconds for --wait")] = 120) -> None:
        """List pending approvals (alias + exact argv)."""
        st = S(ctx)
        with st.guard():
            deadline = time.monotonic() + timeout
            items = st.run(_pending(st))
            while wait and not items and time.monotonic() < deadline:
                time.sleep(WAIT_POLL_S)
                items = st.run(_pending(st))
            if st.json:
                st.out(items)
            else:
                st.out([_view(st, p) for p in items], "\n".join(_fmt(p) for p in items) or "no pending approvals", kind="pending")

    @app.command("approve")
    def approve(ctx: typer.Context, id: str, yes: Annotated[bool, typer.Option("--yes")] = False) -> None:
        """Approve a pending request (id or unique prefix >= 6 chars)."""
        _decide(ctx, "approve", id, yes)

    @app.command("deny")
    def deny(ctx: typer.Context, id: str, yes: Annotated[bool, typer.Option("--yes")] = False) -> None:
        """Deny a pending request."""
        _decide(ctx, "deny", id, yes)

    @app.command("logs")
    def logs(ctx: typer.Context, n: Annotated[int, typer.Option("-n", help="last N records")] = 20,
             follow: Annotated[bool, typer.Option("--follow", "-f")] = False,
             since: Annotated[str | None, typer.Option("--since")] = None,
             type_: Annotated[list[str] | None, typer.Option("--type", help="event type filter (repeat)")] = None,
             ) -> None:
        """Audit tail."""
        st = S(ctx)
        with st.guard():
            audit = st.app().audit
            cut = _since(since) if since else None
            types = set(type_ or [])

            def keep(r: AuditRecord) -> bool:
                return (cut is None or r.ts >= cut) and (not types or r.event_type in types)
            recs = [_rec(r) for r in audit.tail(n) if keep(r)]
            if st.json and not follow:
                st.out(recs)
                return
            for r in recs:
                typer.echo(_line(r))
            if not follow:
                return
            last = recs[-1]["seq"] if recs else (audit.tail(1)[-1].seq if audit.tail(1) else -1)
            try:
                while True:
                    time.sleep(FOLLOW_POLL_S)
                    for r in audit.tail(100):
                        if r.seq > last:
                            last = r.seq
                            if keep(r):
                                typer.echo(json_line(_rec(r)) if st.json else _line(_rec(r)))
            except KeyboardInterrupt:
                return


def json_line(r: dict[str, Any]) -> str:
    import json
    return json.dumps(r, default=str, sort_keys=True)
