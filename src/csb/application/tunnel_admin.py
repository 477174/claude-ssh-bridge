"""Tunnel admin (setup/status) and service admin (install/uninstall/status through a ProcessSupervisor)."""
from __future__ import annotations

from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

from csb.config.schema import Config
from csb.ports import ProcessStatus, ProcessSupervisor, TunnelController, TunnelStatus


class TunnelAdmin:
    def __init__(self, *, cfg: Config, tunnel: TunnelController) -> None:
        self._cfg, self._tunnel = cfg, tunnel

    async def setup(self) -> None:
        t = self._cfg.tunnel
        await self._tunnel.setup(t.name or "", t.hostname, self._cfg.server.port)

    async def status(self) -> TunnelStatus:
        return await self._tunnel.status()


class ServiceAdmin:
    def __init__(self, *, supervisor: ProcessSupervisor, name: str, unit_text: Callable[[], str]) -> None:
        self._sup, self._name, self._unit = supervisor, name, unit_text

    async def install(self, *, start: bool = True) -> Path:
        path = self._sup.install(self._name, self._unit())
        reload_: Callable[[], Awaitable[None]] | None = getattr(self._sup, "reload", None)
        if reload_ is not None:  # systemd_user: daemon-reload before start (Amendment 1 r)
            await reload_()
        if start:
            await self._sup.start(self._name)
        return path

    async def uninstall(self) -> None:
        await self._sup.stop(self._name)
        self._sup.uninstall(self._name)

    async def status(self) -> ProcessStatus:
        return await self._sup.status(self._name)

    async def start(self) -> None:
        await self._sup.start(self._name)

    async def stop(self) -> None:
        await self._sup.stop(self._name)
