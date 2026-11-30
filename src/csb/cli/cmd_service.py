"""csb service install|uninstall|status."""
from __future__ import annotations

from typing import Annotated

import typer

from csb.cli.helpers import ensure_service_user
from csb.cli.state import S
from csb.errors import ConfigError


async def _no(_: str) -> bool:
    return False


service_app = typer.Typer(help="Run csb as a supervised service", no_args_is_help=True)
Sup = Annotated[str | None, typer.Option("--supervisor", help="systemd_user|launchd|foreground")]


@service_app.command("install")
def install(ctx: typer.Context, supervisor: Sup = None,
            system: Annotated[bool, typer.Option("--system")] = False,
            user_unit: Annotated[bool, typer.Option("--user-unit")] = True,
            start: Annotated[bool, typer.Option("--start/--no-start")] = True,
            create_user: Annotated[bool, typer.Option("--create-user", help="create the dedicated service user (asks for confirmation)")] = False) -> None:
    st = S(ctx)
    with st.guard():
        if system:
            raise ConfigError("--system units are not supported yet; use the default user unit")
        app = st.app()
        user = app.cfg.server.service_user
        if create_user:
            ensure_service_user(st, user)
        elif not st.rt.service_users(_no).exists(user):
            typer.echo(f"WARNING: service user {user!r} does not exist: DEGRADED same-user mode (no isolation from your account). "
                       "Re-run with --create-user.", err=True)
        path = st.run(app.service_admin(supervisor).install(start=start))
        st.out({"unit": str(path), "started": start}, f"installed {path}")


@service_app.command("uninstall")
def uninstall(ctx: typer.Context, supervisor: Sup = None) -> None:
    st = S(ctx)
    with st.guard():
        st.run(st.app().service_admin(supervisor).uninstall())
        st.out({"uninstalled": True}, "service uninstalled")


@service_app.command("status")
def status(ctx: typer.Context, supervisor: Sup = None) -> None:
    st = S(ctx)
    with st.guard():
        s = st.run(st.app().service_admin(supervisor).status())
        st.out({"name": s.name, "running": s.running, "pid": s.pid},
               f"{s.name}: {'running' if s.running else 'stopped'}" + (f" (pid {s.pid})" if s.pid else ""))


def register(app: typer.Typer) -> None:
    app.add_typer(service_app, name="service")
