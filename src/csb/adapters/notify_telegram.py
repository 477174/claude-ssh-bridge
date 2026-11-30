"""Telegram bot notifier. Bot token is a secret (in URL): never logged."""
from __future__ import annotations

import logging
from pathlib import Path

import httpx

from csb.config.schema import TelegramCfg
from csb.ports import Notification

log = logging.getLogger(__name__)


class TelegramNotifier:
    name = "telegram"

    def __init__(
        self, cfg: TelegramCfg, *, api_base: str = "https://api.telegram.org",
        timeout_s: float = 5.0, transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._cfg = cfg
        self._base = api_base.rstrip("/")
        self._timeout = timeout_s
        self._transport = transport

    async def notify(self, n: Notification) -> None:
        token = Path(self._cfg.bot_token_file).expanduser().read_text(encoding="utf-8").strip()
        text = f"{n.title}\n\n{n.body}"[:4000]
        try:
            async with httpx.AsyncClient(timeout=self._timeout, transport=self._transport) as c:
                r = await c.post(
                    f"{self._base}/bot{token}/sendMessage",
                    json={"chat_id": self._cfg.chat_id, "text": text,
                          "disable_web_page_preview": True},
                )
                r.raise_for_status()
        except httpx.HTTPError as e:
            log.warning("telegram notify failed: %s", type(e).__name__)
