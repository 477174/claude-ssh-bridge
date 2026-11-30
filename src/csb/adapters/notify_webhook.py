"""Generic webhook notifier: JSON POST signed with HMAC-SHA256 over `<timestamp>.<body>`."""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import time
from pathlib import Path

import httpx

from csb.config.schema import WebhookCfg
from csb.ports import Notification

log = logging.getLogger(__name__)


def sign(secret: bytes, timestamp: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret, timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()


class WebhookNotifier:
    name = "webhook"

    def __init__(
        self, cfg: WebhookCfg, *, timeout_s: float = 5.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._cfg = cfg
        self._timeout = timeout_s
        self._transport = transport

    async def notify(self, n: Notification) -> None:
        body = json.dumps(
            {"title": n.title, "body": n.body, "approval_id": n.approval_id, "priority": n.priority},
            sort_keys=True, separators=(",", ":"),
        ).encode("utf-8")
        ts = str(int(time.time()))
        headers = {"Content-Type": "application/json", "X-CSB-Timestamp": ts}
        if self._cfg.secret_file:
            secret = Path(self._cfg.secret_file).expanduser().read_bytes().strip()
            headers["X-CSB-Signature"] = sign(secret, ts, body)
        try:
            async with httpx.AsyncClient(timeout=self._timeout, transport=self._transport) as c:
                r = await c.post(self._cfg.url, content=body, headers=headers)
                r.raise_for_status()
        except httpx.HTTPError as e:
            log.warning("webhook notify failed: %s", type(e).__name__)
