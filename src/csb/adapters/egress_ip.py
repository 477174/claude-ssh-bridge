"""Public egress-IP resolver (fail closed)."""
from __future__ import annotations

import ipaddress
import socket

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
        self.last_error: str | None = None  # why the last probe gave None ("dns failure", "timeout", ...)

    async def __call__(self, alias: str, a: AliasCfg) -> str | None:
        now = self._clock.monotonic()
        if self._cache is not None and now - self._cache[0] < EGRESS_CACHE_S:
            return self._cache[1]
        ip, self.last_error = await self._probe(self._url)
        self._cache = (now, ip)
        return ip

    @staticmethod
    def _reason(e: BaseException) -> str:
        c: BaseException | None = e
        while c is not None:
            if isinstance(c, socket.gaierror):
                return "dns failure"
            c = c.__cause__ or c.__context__
        if isinstance(e, httpx.TimeoutException):
            return "timeout"
        if isinstance(e, httpx.ConnectError):
            return "connection failed"
        if isinstance(e, httpx.HTTPStatusError):
            return f"http {e.response.status_code}"
        if isinstance(e, ValueError):
            return "response is not an ip"
        return type(e).__name__

    @classmethod
    async def _probe(cls, url: str) -> tuple[str | None, str | None]:
        if not url:
            return None, "no egress_check_url"
        try:
            async with httpx.AsyncClient(timeout=EGRESS_ECHO_TIMEOUT_S, follow_redirects=False) as c:
                r = await c.get(url)
            r.raise_for_status()
            return str(ipaddress.ip_address(r.text.strip())), None
        except (OSError, httpx.HTTPError, ValueError) as e:
            return None, cls._reason(e)
