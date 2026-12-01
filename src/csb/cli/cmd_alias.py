"""csb alias add|remove|list|test. An alias is a Host name from the OWNER's ssh config; the allowlist lives in the root-owned config."""
from __future__ import annotations

from typing import Annotated, Any

import typer

from csb.cli.state import S
from csb.config.loader import ALIAS_RE
from csb.errors import ConfigError, SshError

alias_app = typer.Typer(help="Manage exposed ssh aliases (the executor allowlist)", no_args_is_help=True)


@alias_app.command("add")
def add(ctx: typer.Context, name: str,
        read_pattern: Annotated[list[str] | None, typer.Option("--read-pattern", help="extra read allowlist glob (approval.mode=writes)")] = None) -> None:
    """Allow NAME (must exist in the owner's ~/.ssh/config; connect once with `ssh NAME` to trust its host key). Needs root."""
    st = S(ctx)
    with st.guard():
        if not ALIAS_RE.match(name):
            raise ConfigError(f"invalid alias name {name!r}")
        st.app().aliases.add(name, tuple(read_pattern or ()))
        st.out({"alias": name}, f"alias {name} added; check: csb alias test {name}")


@alias_app.command("remove")
def remove(ctx: typer.Context, name: str) -> None:
    st = S(ctx)
    with st.guard():
        hint = st.app().aliases.remove(name)
        st.out({"removed": name, "hint": hint}, hint)


@alias_app.command("list")
def list_(ctx: typer.Context) -> None:
    st = S(ctx)
    with st.guard():
        rows = st.app().aliases.list()
        st.out(rows, st.table([[r["alias"], ",".join(r["read_patterns"]) or "-"] for r in rows], ["ALIAS", "EXTRA READ PATTERNS"]))


@alias_app.command("test")
def test(ctx: typer.Context, name: Annotated[str | None, typer.Argument()] = None,
         all_: Annotated[bool, typer.Option("--all")] = False) -> None:
    """`ssh <alias> true` through the executor (needs `csb on`)."""
    st = S(ctx)
    with st.guard():
        if all_ == (name is not None):
            raise typer.BadParameter("give exactly one of NAME or --all")
        app = st.app()
        names = [r["alias"] for r in app.aliases.list()] if all_ else [str(name)]
        results: list[dict[str, Any]] = []

        async def go() -> None:
            for n in names:
                try:
                    r = await app.aliases.test(n)
                    results.append({**r, "detail": r.get("output", "")})
                except SshError as e:
                    results.append({"alias": n, "ok": False, "detail": f"{e.code}: {e}"})
        st.run(go())
        text = "\n".join(f'{r["alias"]}: {"ok" if r["ok"] else "FAIL"} {r["detail"]}' for r in results)
        if not all(r["ok"] for r in results):
            raise SshError(text)
        st.out(results, text)


def register(app: typer.Typer) -> None:
    app.add_typer(alias_app, name="alias")
