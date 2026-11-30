"""csb on|off|status|panic|serve (kill switch + daemon)."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Annotated, Any

import typer

from csb.cli.helpers import ctl, drift_list
from csb.cli.runtime import SERVICE_NAME
from csb.cli.state import S, State
from csb.config.generators import connector
from csb.config.loader import expand
from csb.config.schema import Config
from csb.errors import CsbError, PanicLockedError

REVOCATION_STEPS = (
    "Key revoked locally. Next: `csb target uninstall <alias>` for every alias, delete the connector in the client, "
    "disable the identity (Access) application. Resume only with `csb on --clear-panic` after rotating the key.")


async def _tunnel_ingress(st: State, cfg: Config, enable: bool) -> None:
    t = st.svc.tunnel(cfg)
    try:
        await (t.enable_ingress if enable else t.disable_ingress)(cfg.tunnel.hostname)
    except CsbError as e:
        if not enable:
            raise  # cutting ingress must not fail silently
        st.info(f"warning: {e}")


def _revoke_key(cfg: Config) -> bool:
    key = expand(cfg.ssh.key_path)
    if not key.exists():
        return False
    os.chmod(key, 0o000)
    os.replace(key, key.with_name(key.name + ".revoked"))
    return True


def _state_write(st: State, **kw: Any) -> None:
    cur = dict(st.svc.store.read_state())
    cur.pop("unreadable", None)
    st.svc.store.write_state({**cur, **kw})



def register(app: typer.Typer) -> None:
    @app.command("on")
    def on(ctx: typer.Context, clear_panic: Annotated[bool, typer.Option("--clear-panic")] = False) -> None:
        """Enable the bridge (starts the daemon via the supervisor when none runs)."""
        st = S(ctx)
        with st.guard():
            cfg = st.cfg()
            locked = bool(st.svc.store.read_state().get("panic_locked"))
            if locked and not clear_panic:
                raise PanicLockedError("panic lock active; resume with `csb on --clear-panic`")
            if locked and not st.confirm("Clear the panic lock? (a rotated key is required)"):  # --yes never skips this
                raise typer.Abort()
            data = st.run(ctl(st, "on", {"clear_panic": clear_panic}))
            if data is None:  # no daemon: state.json + start via supervisor
                _state_write(st, enabled=True, panic_locked=False if clear_panic else locked)
                sup = st.svc.supervisor(st.svc.default_supervisor())
                st.run(sup.start(SERVICE_NAME))
                data = {"enabled": True, "daemon": "started"}
            st.out(data, "bridge enabled")

    @app.command("off")
    def off(ctx: typer.Context) -> None:
        """Disable the bridge (ingress cut, server stopped)."""
        st = S(ctx)
        with st.guard():
            cfg = st.cfg()
            data = st.run(ctl(st, "off"))
            if data is None:
                _state_write(st, enabled=False)
                st.run(_tunnel_ingress(st, cfg, False))
                data = {"enabled": False, "daemon": "not running"}
            st.out(data, "bridge disabled")

    @app.command("panic")
    def panic(ctx: typer.Context, yes: Annotated[bool, typer.Option("--yes")] = False) -> None:
        """off + lock + revoke key; prints revocation steps."""
        st = S(ctx)
        with st.guard():
            cfg = st.cfg()
            if not st.confirm("PANIC: disable, lock and revoke the bridge key?", assume_yes=yes or st.yes):
                raise typer.Abort()
            data = st.run(ctl(st, "panic"))
            if data is None:  # must persist even when the server is down
                _state_write(st, enabled=False, panic_locked=True)
                try:
                    st.run(_tunnel_ingress(st, cfg, False))
                except CsbError as e:
                    st.info(f"warning: ingress not cut: {e}")
                data = {"panic_locked": True, "key_revoked": _revoke_key(cfg), "daemon": "not running"}
            st.out({**dict(data), "next_steps": REVOCATION_STEPS}, "PANIC done.\n" + REVOCATION_STEPS)

    @app.command("status")
    def status(ctx: typer.Context) -> None:
        """State, tunnel, public reachability, pending, audit head, drift."""
        st = S(ctx)
        with st.guard():
            cfg = st.cfg()
            data = st.run(ctl(st, "status"))
            d: dict[str, Any] = {"daemon": data is not None, **(dict(data) if isinstance(data, dict) else {})}
            state = dict(st.svc.store.read_state())
            d.setdefault("enabled", bool(state.get("enabled")))
            d.setdefault("panic_locked", bool(state.get("panic_locked")))
            d["drift"] = drift_list(st, cfg)
            d["tunnel"] = _tunnel_info(st, cfg)
            d["public_status"] = _public(st, cfg)
            tail = st.svc.audit(cfg).tail(1)
            d["audit_head"] = tail[-1].hash if tail else None
            st.out(d, "\n".join(f"{k}: {v}" for k, v in d.items()))

    @app.command("serve")
    def serve(ctx: typer.Context, start_enabled: Annotated[bool, typer.Option("--start-enabled")] = False,
              config: Annotated[Path | None, typer.Option("--config", help="(service unit passes it here)")] = None) -> None:
        """Foreground server (used by the service unit)."""
        st = S(ctx)
        if config is not None:
            st.config = config
            st._svc = None
        with st.guard():
            cfg = st.cfg()
            state = dict(st.svc.store.read_state())
            locked = bool(state.get("panic_locked")) or bool(state.get("unreadable"))
            if start_enabled and not locked:
                _state_write(st, enabled=True)
            st.run(st.svc.serve(cfg, start_enabled=start_enabled and not locked))


def _tunnel_info(st: State, cfg: Config) -> dict[str, Any]:
    try:
        s = st.run(st.svc.tunnel(cfg).status())
        return {"process_running": s.process_running, "ingress_active": s.ingress_active, "connections": s.connections}
    except CsbError as e:
        return {"error": e.code}


def _public(st: State, cfg: Config) -> int | str | None:
    if cfg.tunnel.provider == "none":
        return None
    try:
        return st.run(st.svc.http_status(connector.url(cfg)))
    except Exception as e:  # noqa: BLE001 - reachability is informational
        return f"unreachable: {type(e).__name__}"
