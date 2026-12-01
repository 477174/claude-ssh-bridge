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
WATCH_S = 2.0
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


def _watch_text(items: list[dict[str, Any]], sel: int) -> str:
    """Plain frame: every item with its exact argv, the selected one marked, and the exact decide commands."""
    if not items:
        return "no pending approvals (refresh 2s, Ctrl-C exits)"
    out = []
    for i, p in enumerate(items):
        out.append(f"{'>' if i == sel else ' '} {_fmt(p)}")
    pid = items[sel]["approval_id"]
    out.append(f"keys: a=approve d=deny n=next on '>' | csb approve {str(pid)[:8]} / csb deny {str(pid)[:8]} | Ctrl-C exits")
    return "\n".join(out)


def _read_key(timeout: float, fd: int | None = None) -> str:
    """One key within `timeout` s from the terminal ('' = none / no TTY)."""
    import select
    import sys
    if not sys.stdin.isatty():
        time.sleep(timeout)
        return ""
    r, _, _ = select.select([sys.stdin], [], [], timeout)
    return sys.stdin.read(1) if r else ""


def _watch(st: State, key: Any = _read_key, frames: int | None = None) -> None:
    """Live pending view; refresh every WATCH_S; a/d decide the selected item. Ctrl-C exits."""
    import sys
    tty = sys.stdin.isatty() and sys.stdout.isatty()
    old = None
    if tty:
        import termios
        import tty as _tty
        old = termios.tcgetattr(sys.stdin)
        _tty.setcbreak(sys.stdin)
    sel, n = 0, 0
    try:
        while frames is None or n < frames:
            n += 1
            items = st.run(_pending(st))
            sel = min(sel, max(len(items) - 1, 0))
            if tty:
                typer.echo("\x1b[2J\x1b[H", nl=False)
            typer.echo(_watch_text(items, sel))
            k = key(WATCH_S)
            if k == "n" and items:
                sel = (sel + 1) % len(items)
            elif k in ("a", "d") and items:
                op = "approve" if k == "a" else "deny"
                st.run(st.rt.run_op(st.app(), op, {"id": items[sel]["approval_id"]}))
                typer.echo(f"{op}d {items[sel]['approval_id']}")
    except KeyboardInterrupt:
        return
    finally:
        if old is not None:
            import termios
            termios.tcsetattr(sys.stdin, termios.TCSADRAIN, old)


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
                timeout: Annotated[int, typer.Option("--timeout", help="seconds for --wait")] = 120,
                watch: Annotated[bool, typer.Option("--watch", help="live view, refresh 2s; a=approve d=deny n=next; Ctrl-C exits")] = False) -> None:
        """List pending approvals (alias + exact argv)."""
        st = S(ctx)
        with st.guard():
            if watch:
                _watch(st)
                return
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
