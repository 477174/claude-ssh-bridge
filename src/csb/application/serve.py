"""Serve lifecycle: drift refusal, start state, per-alias egress warnings, idle loop, tunnel, server."""
from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import Awaitable, Callable

from csb.config.schema import Config
from csb.errors import BridgeLockedError, CsbError

from .bridge_state import BridgeStateService, SetBridgeState
from .config_admin import CheckDrift
from .execute_command import ExecuteCommand
from .idle import IdleMonitor

log = logging.getLogger("csb.serve")
OAUTH_GC_INTERVAL_S = 300


class Serve:
    def __init__(self, *, cfg: Config, state: BridgeStateService, set_state: SetBridgeState, drift: CheckDrift,
                 execute: ExecuteCommand, idle: IdleMonitor, start_tunnel: Callable[[], Awaitable[None]],
                 stop_tunnel: Callable[[], Awaitable[None]], disable_ingress: Callable[[], Awaitable[None]],
                 oauth_gc: Callable[[], Awaitable[object]] | None = None) -> None:
        self._cfg, self._state, self._set, self._drift, self._exec, self._idle = cfg, state, set_state, drift, execute, idle
        self._start_tunnel, self._stop_tunnel, self._off_ingress = start_tunnel, stop_tunnel, disable_ingress
        self._oauth_gc = oauth_gc

    async def egress_warnings(self) -> list[str]:
        """Global startup warning only; the refusal itself is per alias at call time."""
        out = []
        for name, a in self._cfg.aliases.items():
            try:
                await self._exec.check_egress(name, a)
            except CsbError as e:
                out.append(f"{name}: {e}")
        return out

    async def _gc_loop(self) -> None:
        assert self._oauth_gc is not None
        while True:
            try:
                await self._oauth_gc()
            except Exception:
                log.exception("oauth gc failed")
            await asyncio.sleep(OAUTH_GC_INTERVAL_S)

    async def run(self, run_server: Callable[[], Awaitable[None]], stop_server: Callable[[], None],
                  *, start_enabled: bool = False) -> None:
        await self._drift.run(raise_on_drift=True)  # refuse to serve on drift
        for w in await self.egress_warnings():
            log.warning("egress mismatch (alias refused at call time): %s", w)
        locked = False
        try:
            await self._start_tunnel()
        except BridgeLockedError:  # H14: boot is LOCKED; `csb on` unlocks and starts the tunnel
            locked = True
            log.warning("vault locked: tunnel not started until `csb on`")
        v = self._state.view()
        if start_enabled and not v.panic_locked and not v.key_revoked and not locked:
            try:
                await self._set.enable(actor="serve")
            except BridgeLockedError:
                log.warning("vault locked: bridge stays off until `csb on`")
        elif not v.enabled:
            try:
                await self._off_ingress()  # fail safe: a disabled bridge must not be routed
            except CsbError:
                log.exception("could not disable ingress at startup")
        idle = asyncio.create_task(self._idle.run()) if self._cfg.bridge.idle_auto_off_minutes > 0 else None
        gc = asyncio.create_task(self._gc_loop()) if self._oauth_gc is not None else None
        try:
            await run_server()
        finally:
            stop_server()
            if gc is not None:
                gc.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await gc
            if idle is not None:
                idle.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await idle
            with contextlib.suppress(CsbError):
                await self._stop_tunnel()
