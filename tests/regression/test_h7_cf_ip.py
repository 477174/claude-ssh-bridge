"""H7: CF-Connecting-IP is trusted only from a loopback peer with provider=cloudflare and audit.trust_cf_connecting_ip."""
from __future__ import annotations

import pytest

from csb.adapters.mcp_server import REMOTE_ADDR_KEY, AuthMiddleware, resolve_remote_addr
from csb.events import AccessDenied
from tests.fakes.ports import FakeClock

H = {"cf-connecting-ip": "203.0.113.9"}


def r(peer, headers=H, *, trust=True, provider="cloudflare"):
    return resolve_remote_addr(peer, headers, trust_cf_connecting_ip=trust, tunnel_provider=provider)


@pytest.mark.parametrize("peer", ["127.0.0.1", "::1"])
def test_h7_cf_ip_loopback_valid_header_used(peer):
    assert r(peer) == "203.0.113.9"
    assert r(peer, {"cf-connecting-ip": "2001:db8::1"}) == "2001:db8::1"


def test_h7_cf_ip_non_loopback_peer_ignored():
    assert r("198.51.100.4") == "198.51.100.4"
    assert r(None) is None


@pytest.mark.parametrize("bad", ["garbage", "", "203.0.113.1, 203.0.113.2", "999.1.1.1", "203.0.113.1 evil"])
def test_h7_cf_ip_garbage_header_falls_back_to_peer(bad):
    assert r("127.0.0.1", {"cf-connecting-ip": bad}) == "127.0.0.1"


def test_h7_cf_ip_provider_none_or_flag_off_ignored():
    assert r("127.0.0.1", provider="none") == "127.0.0.1"
    assert r("127.0.0.1", trust=False) == "127.0.0.1"


class _Verifier:
    async def verify(self, token):
        raise AssertionError("not reached")


async def _call(mw, peer, headers):
    sent = []

    async def send(m):
        sent.append(m)

    async def receive():
        return {"type": "http.disconnect"}
    scope = {"type": "http", "path": "/mcp", "client": (peer, 1234),
             "headers": [(b"host", b"127.0.0.1"), *[(k.encode(), v.encode()) for k, v in headers.items()]]}
    await mw(scope, receive, send)
    return scope, sent


async def test_h7_cf_ip_middleware_audits_resolved_addr_and_exposes_scope_key():
    seen: list[AccessDenied] = []

    async def pub(e):
        seen.append(e)

    async def app(*_):
        raise AssertionError

    mw = AuthMiddleware(app, verifier=_Verifier(), extract=lambda h: None, public_hostname="csb.example.com", clock=FakeClock(),
                        publish=pub, trust_cf_connecting_ip=True, tunnel_provider="cloudflare")
    scope, _ = await _call(mw, "127.0.0.1", H)
    assert scope[REMOTE_ADDR_KEY] == "203.0.113.9" and seen[-1].remote_addr == "203.0.113.9"
    await _call(mw, "198.51.100.4", H)  # spoof from a non-loopback peer
    assert seen[-1].remote_addr == "198.51.100.4"
