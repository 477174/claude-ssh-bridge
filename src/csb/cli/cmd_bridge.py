"""csb on|off|status|panic|serve (kill switch + daemon). Amendment 13: `on|off|panic|status` are run by the OWNER or root and talk to
the executor socket (authority) and the daemon's control socket; no App is built (no state is created under the caller's home)."""
from __future__ import annotations

import contextlib
from pathlib import Path
from typing import Annotated, Any

import typer

from csb.cli.state import S, State
from csb.config.generators import connector
from csb.errors import CsbError, ExecutorUnavailableError, PanicLockedError


def _public(st: State, cfg: Any) -> int | str | None:
    if cfg.tunnel.provider == "none":
        return None
    try:
        return st.run(st.rt.http_status(connector.url(cfg)))
    except Exception as e:  # noqa: BLE001 - reachability is informational
        return f"unreachable: {type(e).__name__}"


async def _executor_view(st: State, cfg: Any) -> dict[str, Any]:
    try:
        e = await st.rt.executor(cfg).status()
    except CsbError as err:
        return {"error": err.code, "message": str(err)}
    return {"on": e.on, "since": e.since.isoformat() if e.since else None, "aliases": list(e.aliases), "inflight": e.inflight}


def register(app: typer.Typer) -> None:
    @app.command("on")
    def on(ctx: typer.Context, clear_panic: Annotated[bool, typer.Option("--clear-panic")] = False) -> None:
        """Turn the bridge ON (owner or root; no prompt): executor ON, then tunnel/ingress via the daemon."""
        st = S(ctx)
        with st.guard():
            cfg = st.cfg()
            ex = st.rt.executor(cfg)
            pre = dict(st.run(st.rt.daemon_op(cfg, st.store, "status", None)) or {})  # daemon must run BEFORE the executor is switched on
            if pre.get("panic_locked") and not clear_panic:
                raise PanicLockedError("panic lock active; resume with `csb on --clear-panic`")
            if clear_panic and not st.confirm("Clear the panic lock?"):  # --yes never skips
                raise typer.Abort()

            async def go() -> Any:
                await ex.set_on(True, reason="csb on")
                try:
                    return await st.rt.daemon_op(cfg, st.store, "on", {"clear_panic": clear_panic})
                except BaseException:
                    with contextlib.suppress(CsbError):  # never leave the executor ON when the daemon refused
                        await ex.set_on(False, reason="csb on failed")
                    raise
            data = st.run(go())
            st.out(dict(data or {}), "bridge enabled")

    @app.command("off")
    def off(ctx: typer.Context) -> None:
        """Turn the bridge OFF: executor off, tunnel down, grants revoked (bridge.revoke_on_off)."""
        st = S(ctx)
        with st.guard():
            cfg = st.cfg()
            ex = st.rt.executor(cfg)
            warn: list[str] = []

            async def go() -> Any:
                try:
                    await ex.set_on(False, reason="csb off")
                except ExecutorUnavailableError as e:
                    warn.append(f"executor unreachable (no command can run): {e}")
                return await st.rt.daemon_op(cfg, st.store, "off", None)
            data = dict(st.run(go()) or {})
            for w in warn:
                st.info(f"warning: {w}")
            st.out({**data, "warnings": warn}, "bridge disabled")

    @app.command("panic")
    def panic(ctx: typer.Context, yes: Annotated[bool, typer.Option("--yes")] = False,
              keep_tunnel_credential: Annotated[bool, typer.Option("--keep-tunnel-credential", help="drills: do not delete the credential copy")] = False) -> None:
        """Emergency stop: executor off + units stopped, grants revoked, tunnel stopped, panic lock. Prints follow-up steps."""
        st = S(ctx)
        with st.guard():
            if not st.confirm("PANIC: switch off the executor, revoke all sessions and stop the tunnel?", assume_yes=yes or st.yes):
                raise typer.Abort()
            cfg = st.cfg()
            ex = st.rt.executor(cfg)
            warn: list[str] = []

            async def go() -> dict[str, Any]:
                try:
                    await ex.set_on(False, reason="csb panic")
                except ExecutorUnavailableError:
                    pass  # already down: nothing can run
                except CsbError as e:
                    warn.append(f"executor not switched off: {e}")
                try:
                    await st.rt.stop_executor_units()
                except CsbError as e:
                    warn.append(f"executor units not stopped (run as root): {e}")
                try:
                    return dict(await st.rt.daemon_op(cfg, st.store, "panic", {"keep_tunnel_credential": True} if keep_tunnel_credential else None) or {})
                except CsbError as e:
                    warn.append(f"daemon not stopped/revoked (sessions stay valid but the executor is off): {e}")
                    return {}
            data = st.run(go())
            data["warnings"] = [*warn, *data.get("warnings", [])]
            steps = list(data.get("revocation_steps") or [])
            text = "PANIC done.\n" + "\n".join(f"- {x}" for x in steps) + "".join(f"\nwarning: {w}" for w in data["warnings"])
            st.out(data, text)

    @app.command("status")
    def status(ctx: typer.Context) -> None:
        """State, executor, tunnel, public reachability, sessions, pending, audit head."""
        st = S(ctx)
        with st.guard():
            cfg = st.cfg()
            try:
                d: dict[str, Any] = {"daemon": True, **dict(st.run(st.rt.daemon_op(cfg, st.store, "status", None)) or {})}
            except CsbError as e:
                d = {"daemon": False, "server": "stopped", "enabled": False, "panic_locked": False, "daemon_error": str(e)}
            if not d.get("tunnel"):  # daemon down / tunnel not running: still show what the config says
                d["tunnel"] = {"provider": cfg.tunnel.provider, "hostname": cfg.tunnel.hostname, "process_running": False}
            d["executor"] = st.run(_executor_view(st, cfg))
            d["public_status"] = _public(st, cfg)
            st.out(d, "\n".join(f"{k}: {v}" for k, v in d.items()), kind="status")

    @app.command("serve")
    def serve(ctx: typer.Context, start_enabled: Annotated[bool, typer.Option("--start-enabled")] = False,
              allow_uid: Annotated[list[int] | None, typer.Option("--allow-uid", help="uid allowed on the control socket (repeatable; default: current uid and 0)")] = None,
              config: Annotated[Path | None, typer.Option("--config", help="(service unit passes it here)")] = None) -> None:
        """Foreground server (used by the service unit). Stays locked after panic."""
        st = S(ctx)
        if config is not None:
            st.reset(config)
        with st.guard():
            st.run(st.rt.serve(st.config, start_enabled, set(allow_uid) if allow_uid else None))
