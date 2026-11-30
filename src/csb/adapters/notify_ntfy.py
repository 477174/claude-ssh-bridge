"""ntfy push notifier. Topic/token are secrets: read from files, never logged or put in messages."""
from __future__ import annotations

import logging
from pathlib import Path

import httpx

from csb.config.schema import NtfyCfg
from csb.ports import Notification

log = logging.getLogger(__name__)
_PRIO = {"low": "low", "default": "default", "high": "high"}


def _read(p: str) -> str:
    return Path(p).expanduser().read_text(encoding="utf-8").strip()


def _hdr(s: str) -> str:
    return s.encode("ascii", "replace").decode("ascii").replace("\n", " ")[:200]


class NtfyNotifier:
    name = "ntfy"

    def __init__(
        self, cfg: NtfyCfg, *, timeout_s: float = 5.0, transport: httpx.AsyncBaseTransport | None = None
    ) -> None:
        self._cfg = cfg
        self._timeout = timeout_s
        self._transport = transport

    async def notify(self, n: Notification) -> None:
        topic = _read(self._cfg.topic_file) if self._cfg.topic_file else self._cfg.topic
        headers = {"Title": _hdr(n.title), "Priority": _PRIO[n.priority], "Tags": "lock"}
        if self._cfg.token_file:
            headers["Authorization"] = f"Bearer {_read(self._cfg.token_file)}"
        url = f"{self._cfg.server.rstrip('/')}/{topic}"
        try:
            async with httpx.AsyncClient(timeout=self._timeout, transport=self._transport) as c:
                r = await c.post(url, content=n.body.encode("utf-8"), headers=headers)
                r.raise_for_status()
        except httpx.HTTPError as e:  # URL holds the topic: log type only
            log.warning("ntfy notify failed: %s", type(e).__name__)
