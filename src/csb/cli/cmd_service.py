"""csb service install|uninstall|status."""
from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from csb.cli.runtime import SERVICE_NAME
from csb.cli.state import S
from csb.config.generators import service as gen
from csb.config.loader import config_hash
from csb.errors import ConfigError

service_app = typer.Typer(help="Run csb as a supervised service", no_args_is_help=True)
Sup = Annotated[str | None, typer.Option("--supervisor", help="systemd_user|launchd|foreground")]
KINDS = ("systemd_user", "launchd", "foreground")


def _kind(st, sup: str | None) -> str:  # type: ignore[no-untyped-def]
    k = sup or st.svc.default_supervisor()
    if k not in KINDS:
        raise typer.BadParameter(f"--supervisor must be one of {', '.join(KINDS)}")
    return str(k)


@service_app.command("install")
def install(ctx: typer.Context, supervisor: Sup = None,
            system: Annotated[bool, typer.Option("--system")] = False,
            user_unit: Annotated[bool, typer.Option("--user-unit")] = True) -> None:
    st = S(ctx)
    with st.guard():
        cfg = st.cfg()
        kind = _kind(st, supervisor)
        if system:
            raise ConfigError("--system units are not supported yet; use the default user unit")
        if kind == "foreground":
            st.out({"supervisor": kind}, "foreground: no unit installed; run `csb serve --start-enabled`")
            return
        user = st.run(st.svc.ensure_service_user(cfg.server.service_user))
        sup = st.svc.supervisor(kind)
        h = config_hash(cfg)
        cpath = Path(st.svc.store.path())
        sdir = st.svc.store.state_dir()
        unit = (gen.launchd_plist if kind == "launchd" else gen.systemd_unit)(
            cfg, h, exec_path=st.svc.exec_path(), config_path=cpath, state_dir=sdir)
        path = sup.install(SERVICE_NAME, unit)
        reload = getattr(sup, "reload", None)
        if reload is not None:  # systemd: daemon-reload before start (amendment r)
            st.run(reload())
        st.out({"supervisor": kind, "unit": str(path), "service_user": user},
               f"installed {path}" + ("" if user else "\nwarning: degraded same-user mode (no service user)"))


@service_app.command("uninstall")
def uninstall(ctx: typer.Context, supervisor: Sup = None) -> None:
    st = S(ctx)
    with st.guard():
        st.cfg()
        kind = _kind(st, supervisor)
        sup = st.svc.supervisor(kind)
        st.run(sup.stop(SERVICE_NAME))
        sup.uninstall(SERVICE_NAME)
        reload = getattr(sup, "reload", None)
        if reload is not None:
            st.run(reload())
        st.out({"supervisor": kind, "uninstalled": True}, "service uninstalled")


@service_app.command("status")
def status(ctx: typer.Context, supervisor: Sup = None) -> None:
    st = S(ctx)
    with st.guard():
        kind = _kind(st, supervisor)
        s = st.run(st.svc.supervisor(kind).status(SERVICE_NAME))
        st.out({"supervisor": kind, "name": s.name, "running": s.running, "pid": s.pid},
               f"{s.name}: {'running' if s.running else 'stopped'}" + (f" (pid {s.pid})" if s.pid else ""))


def register(app: typer.Typer) -> None:
    app.add_typer(service_app, name="service")
