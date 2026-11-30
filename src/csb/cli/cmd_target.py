"""csb target authorized-key|plan|install|uninstall|status."""
from __future__ import annotations

from typing import Annotated

import typer

from csb.cli.state import State, S
from csb.config.generators import authorized_keys
from csb.errors import AliasNotAllowedError, ConfigError

target_app = typer.Typer(help="Install/inspect the restricted key + gate on a target", no_args_is_help=True)
Via = Annotated[str | None, typer.Option("--via", help="existing ssh alias with admin access (default: the alias itself)")]


def _confirm_cb(st: State, assume_yes: bool):  # type: ignore[no-untyped-def]
    async def confirm(plan: str) -> bool:
        typer.echo(plan)
        return st.confirm("Apply this plan to the target?", assume_yes=assume_yes)
    return confirm


@target_app.command("authorized-key")
def authorized_key(ctx: typer.Context, alias: str) -> None:
    st = S(ctx)
    with st.guard():
        app = st.app()
        a = app.cfg.aliases.get(alias)
        if a is None:
            raise AliasNotAllowedError(f"alias {alias!r} is not configured", alias=alias)
        line = authorized_keys.render(app.keys.show_pub(), a.egress_cidrs, allow_any_source=a.allow_any_source)
        st.out({"alias": alias, "authorized_key": line}, line)


@target_app.command("plan")
def plan(ctx: typer.Context, alias: str, via: Via = None) -> None:
    st = S(ctx)
    with st.guard():
        text = st.app().targets.plan(alias, via=via or alias)
        st.out({"alias": alias, "plan": text}, text)


@target_app.command("install")
def install(ctx: typer.Context, alias: str, via: Via = None,
            create_user: Annotated[bool, typer.Option("--create-user")] = False,
            dry_run: Annotated[bool, typer.Option("--dry-run")] = False,
            yes: Annotated[bool, typer.Option("--yes")] = False) -> None:
    st = S(ctx)
    with st.guard():
        if create_user:
            raise ConfigError("--create-user is not supported by the installer yet (see docs/contract-requests/WP8.md)")
        app = st.app(_confirm_cb(st, yes or st.yes))
        text = st.run(app.targets.install(alias, via=via or alias, dry_run=dry_run))
        if dry_run:
            st.out({"alias": alias, "dry_run": True, "plan": text}, text)
        else:
            st.out({"alias": alias, "installed": True}, f"installed on {alias}; verify: csb alias test {alias}")


@target_app.command("uninstall")
def uninstall(ctx: typer.Context, alias: str, via: Via = None,
              yes: Annotated[bool, typer.Option("--yes")] = False) -> None:
    st = S(ctx)
    with st.guard():
        st.run(st.app(_confirm_cb(st, yes or st.yes)).targets.uninstall(alias, via=via or alias))
        st.out({"alias": alias, "installed": False}, f"uninstalled from {alias}")


@target_app.command("status")
def status(ctx: typer.Context, alias: str, via: Via = None) -> None:
    st = S(ctx)
    with st.guard():
        res = dict(st.run(st.app().targets.status(alias, via=via or alias)))
        st.out({"alias": alias, **res}, "\n".join(f"{k}: {v}" for k, v in res.items()))


def register(app: typer.Typer) -> None:
    app.add_typer(target_app, name="target")
