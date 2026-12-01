"""D3: an unknown egress IP carries the reason (dns failure, timeout, http N, not an ip)."""
from __future__ import annotations

import socket

import httpx
import pytest

from csb.adapters.egress_ip import EgressIp
from tests.fakes.ports import FakeClock


class _C:
    def __init__(self, exc=None, text="203.0.113.9", status=200):
        self.exc, self.text, self.status = exc, text, status

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    async def get(self, url):
        if self.exc:
            raise self.exc
        return httpx.Response(self.status, text=self.text, request=httpx.Request("GET", url))


def _dns():
    e = httpx.ConnectError("x")
    e.__cause__ = socket.gaierror(-3, "Temporary failure in name resolution")
    return e


@pytest.mark.parametrize("kw,ip,reason", [
    ({}, "203.0.113.9", None),
    ({"exc": _dns()}, None, "dns failure"),
    ({"exc": httpx.ConnectTimeout("t")}, None, "timeout"),
    ({"status": 503}, None, "http 503"),
    ({"text": "<html>"}, None, "response is not an ip"),
])
async def test_egress_reason(monkeypatch, kw, ip, reason):
    monkeypatch.setattr(httpx, "AsyncClient", lambda **k: _C(**kw))
    e = EgressIp(FakeClock(), "https://x.example")
    assert await e("", None) == ip  # type: ignore[arg-type]
    assert e.last_error == reason
