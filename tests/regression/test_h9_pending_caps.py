"""H9: pending transaction caps + fast GC + audited-401 throttle."""
from __future__ import annotations

import pytest

from csb import events as ev
from csb.adapters.mcp_server import AuthMiddleware
from csb.errors import TooManyPendingError
from tests.fakes.ports import FakeClock
from tests.integration.test_oauth_support import oauth_stack, pkce
from tests.unit.application.test_oauth_world import make_world


async def test_h9_caps_per_client():
    w = make_world(max_pending_txns_per_client=2, max_pending_txns=50)
    c = await w.dcr()
    await w.begin(c)
    await w.begin(c)
    with pytest.raises(TooManyPendingError) as e:
        await w.begin(c)
    assert e.value.details["retry_after_s"] == 30
    await w.begin(await w.dcr(name="other"))  # other client unaffected


async def test_h9_caps_global_and_no_event_on_refusal():
    w = make_world(max_pending_txns_per_client=10, max_pending_txns=2)
    await w.begin(await w.dcr())
    await w.begin(await w.dcr(name="b"))
    before = len(w.events(ev.ConsentRequested))
    with pytest.raises(TooManyPendingError):
        await w.begin(await w.dcr(name="c"))
    assert len(w.events(ev.ConsentRequested)) == before and await w.store.count_txns(w.clock.now()) == 2


async def test_h9_expired_gc():
    w = make_world(max_pending_txns_per_client=10, max_pending_txns=5)
    c = await w.dcr()
    for _ in range(5):
        await w.begin(c)
    w.clock.advance(w.cfg.auth.builtin.login_ttl_s + 1)  # all expired: frees the slots (count ignores expired; GC drops the rows)
    await w.begin(c)  # expired rows no longer count: the slots are free even before they are physically dropped
    await w.svc.gc()  # rows are dropped by the periodic GC (Serve: every 300 s)
    assert len(w.store.txns) == 1


async def test_h9_gc_deletes_expired_txns():
    w = make_world()
    await w.begin()
    w.clock.advance(w.cfg.auth.builtin.login_ttl_s + 1)
    assert await w.svc.gc() >= 1 and w.store.txns == {}


async def test_h9_caps_http_429_retry_after():
    async with oauth_stack(max_pending_txns_per_client=1, require_cli_consent_for_new_client=False) as st:
        cid = (await st.register()).json()["client_id"]
        _, ch = pkce()
        assert (await st.authorize(cid, challenge=ch)).status_code == 302
        r = await st.authorize(cid, challenge=ch)
        assert r.status_code == 429 and r.headers["retry-after"] == "30"
        assert "location" not in r.headers


async def test_h9_401_audit_throttle():
    seen = []
    clock = FakeClock()

    async def pub(e):
        seen.append(e)

    async def app(*_):
        raise AssertionError

    mw = AuthMiddleware(app, verifier=None, extract=lambda h: None, public_hostname="csb.example.com", clock=clock, publish=pub)

    async def hit(ip):
        async def send(m): ...
        async def receive(): return {"type": "http.disconnect"}
        await mw({"type": "http", "path": "/mcp", "client": (ip, 1), "headers": [(b"host", b"127.0.0.1")]}, receive, send)
    for _ in range(5):
        await hit("198.51.100.1")
    await hit("198.51.100.2")
    assert len(seen) == 2  # one per address within 10 s
    clock.advance(11)
    await hit("198.51.100.1")
    assert len(seen) == 3
