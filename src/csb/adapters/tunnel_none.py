"""`none` tunnel provider: bring-your-own reverse proxy. Lifecycle is a no-op; status probes the local port."""
from __future__ import annotations

import asyncio

from csb.ports import TunnelStatus


class NoneTunnelController:
    provider = "none"

    def __init__(self, port: int, probe_timeout_s: float = 1.0) -> None:
        self._port = port
        self._timeout = probe_timeout_s

    async def _listening(self) -> bool:
        try:
            _, w = await asyncio.wait_for(
                asyncio.open_connection("127.0.0.1", self._port), self._timeout)
        except (OSError, asyncio.TimeoutError):
            return False
        w.close()
        return True

    async def status(self) -> TunnelStatus:
        up = await self._listening()
        return TunnelStatus(cloudflared_version=None, process_running=up,
                            ingress_active=up, connections=0)

    async def start(self) -> None: ...
    async def stop(self) -> None: ...
    async def disable_ingress(self, hostname: str) -> None: ...
    async def enable_ingress(self, hostname: str) -> None: ...
    async def setup(self, tunnel_name: str, hostname: str, local_port: int) -> None: ...
