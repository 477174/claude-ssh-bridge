from __future__ import annotations

import hashlib
import hmac
import json

import httpx

from csb.adapters.notify_ntfy import NtfyNotifier
from csb.adapters.notify_telegram import TelegramNotifier
from csb.adapters.notify_webhook import WebhookNotifier
from csb.config.schema import NtfyCfg, TelegramCfg, WebhookCfg
from csb.ports import Notification

N = Notification(title="csb approval: web-1", body="cmd: ls\napprove: csb approve abc", approval_id="abc")


def _t(seen, status=200):
    def h(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return httpx.Response(status)
    return httpx.MockTransport(h)


async def test_ntfy(tmp_path):
    tf = tmp_path / "topic"
    tf.write_text("sekret-topic\n")
    tk = tmp_path / "tok"
    tk.write_text("tk_123\n")
    seen: list[httpx.Request] = []
    cfg = NtfyCfg(server="https://ntfy.example.com/", topic="x", topic_file=str(tf), token_file=str(tk))
    await NtfyNotifier(cfg, transport=_t(seen)).notify(N)
    r = seen[0]
    assert str(r.url) == "https://ntfy.example.com/sekret-topic"
    assert r.headers["authorization"] == "Bearer tk_123" and r.headers["priority"] == "high"
    assert b"csb approve abc" in r.content and "http" not in r.content.decode()


async def test_telegram(tmp_path):
    tf = tmp_path / "bt"
    tf.write_text("123:AAA\n")
    seen: list[httpx.Request] = []
    await TelegramNotifier(TelegramCfg(bot_token_file=str(tf), chat_id="42"), transport=_t(seen)).notify(N)
    assert seen[0].url.path == "/bot123:AAA/sendMessage"
    body = json.loads(seen[0].content)
    assert body["chat_id"] == "42" and "123:AAA" not in body["text"]


async def test_webhook_hmac(tmp_path):
    sf = tmp_path / "s"
    sf.write_bytes(b"shh\n")
    seen: list[httpx.Request] = []
    await WebhookNotifier(WebhookCfg(url="https://hook.example.com/x", secret_file=str(sf)), transport=_t(seen)).notify(N)
    r = seen[0]
    exp = "sha256=" + hmac.new(b"shh", r.headers["x-csb-timestamp"].encode() + b"." + r.content, hashlib.sha256).hexdigest()
    assert r.headers["x-csb-signature"] == exp
    assert json.loads(r.content)["approval_id"] == "abc" and b"shh" not in r.content


async def test_failures_swallowed_and_do_not_leak(tmp_path, caplog):
    tf = tmp_path / "topic"
    tf.write_text("sekret-topic")
    cfg = NtfyCfg(topic="x", topic_file=str(tf))
    await NtfyNotifier(cfg, transport=_t([], 500)).notify(N)
    def boom(req):
        raise httpx.ConnectTimeout("t", request=req)
    await NtfyNotifier(cfg, transport=httpx.MockTransport(boom)).notify(N)
    assert "sekret-topic" not in caplog.text
