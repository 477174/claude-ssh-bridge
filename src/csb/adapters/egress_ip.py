"""Public egress-IP resolver (fail closed)."""
from __future__ import annotations

import ipaddress

import httpx

from csb.config.schema import AliasCfg
from csb.ports import Clock

EGRESS_CACHE_S = 60.0
EGRESS_ECHO_TIMEOUT_S = 5.0


class EgressIp:
    """Current public egress IP from `[bridge] egress_check_url` (https GET, plain-text IP), cached. Fail closed: any problem,
    an empty URL or a non-IP body => None (callers refuse aliases with from= restrictions, reason "unknown")."""

    def __init__(self, clock: Clock, url: str) -> None:
        self._clock, self._url = clock, url
        self._cache: tuple[float, str | None] | None = None

    async def __call__(self, alias: str, a: AliasCfg) -> str | None:
        now = self._clock.monotonic()
        if self._cache is not None and now - self._cache[0] < EGRESS_CACHE_S:
            return self._cache[1]
        ip = await self._resolve(self._url)
        self._cache = (now, ip)
        return ip

    @staticmethod
    async def _resolve(url: str) -> str | None:
        if not url:
            return None
        try:
            async with httpx.AsyncClient(timeout=EGRESS_ECHO_TIMEOUT_S, follow_redirects=False) as c:
                r = await c.get(url)
            r.raise_for_status()
            return str(ipaddress.ip_address(r.text.strip()))
        except (OSError, httpx.HTTPError, ValueError):
            return None
