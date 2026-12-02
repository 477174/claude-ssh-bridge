"""csb service install|uninstall|harden|status."""
from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path
from typing import Annotated

import typer

from csb.cli.helpers import ensure_service_user, install_for_service_user
from csb.cli.runtime import maybe_delegate
from csb.cli.state import S
from csb.config.loader import read_install_exe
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
        user = st.cfg().server.service_user
        if create_user:
            ensure_service_user(st, user)
        elif not st.rt.service_users(_no).exists(user):
            typer.echo(f"WARNING: service user {user!r} does not exist: DEGRADED same-user mode (no isolation from your account). "
                       "Re-run with --create-user.", err=True)
        ops = st.rt.root_ops()
        if ops is not None and os.geteuid() == 0 and user != "root" and st.rt.service_users(_no).exists(user):
            # root steps: csb installed under /opt/csb for the service user + /etc/csb/{install.json,config-path}; then the rest
            # (unit install) runs AS the service user, so root never creates csb state under /root.
            install_for_service_user(st, ops)
            if st.injected is None:
                maybe_delegate([a for a in sys.argv[1:] if a != "--create-user"], user, force=True)
        app = st.app()
        path = st.run(app.service_admin(supervisor).install(start=start))
        st.out({"unit": str(path), "started": start}, f"installed {path}")


@service_app.command("harden")
def harden(ctx: typer.Context,
           check: Annotated[bool, typer.Option("--check", help="read-only report")] = False,
           seal_only: Annotated[bool, typer.Option("--seal-only", hidden=True)] = False,
           allow_wsl_automount: Annotated[bool, typer.Option("--allow-wsl-automount", help="explicit opt-in: also write /etc/wsl.conf (affects the whole distro)")] = False) -> None:
    """(root) seal audit segments (chattr +a), install the sealing .path unit, config pointer; WSL snippet only with --allow-wsl-automount."""
    st = S(ctx)
    with st.guard():
        if os.geteuid() != 0:
            raise ConfigError("service harden needs root: run `sudo csb service harden`")
        ops = st.rt.root_ops()
        if ops is None:
            raise ConfigError("root operations are not wired in this build")
        cfg = st.store.load()
        audit = Path(cfg.audit.path)
        if str(audit).startswith("~"):  # root's ~ is not the service user's
            audit = Path(st.rt.service_home(cfg.server.service_user)) / str(audit)[2:]
        elif not audit.is_absolute():  # schema 2: state-relative (the SERVICE user's state dir), never the caller's cwd
            audit = st.store.state_dir() / audit
        rep = st.run(ops.harden(audit, st.store.path().resolve(), read_install_exe() or shutil.which("csb") or sys.argv[0],
                                check=check, seal_only=seal_only, run=ops.run_argv, wsl=None if allow_wsl_automount else False,
                                confirm=lambda plan: st.confirm(plan, assume_yes=st.yes)))
        st.out(rep, json.dumps(rep, indent=2, default=str, sort_keys=True))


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
