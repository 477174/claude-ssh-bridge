"""Audit subscriber for the OAuth events (no notifier since Amendment 13), Serve gc, grant revocation hooks of off/idle/panic."""
import asyncio
from datetime import timedelta

import pytest

from csb import application as app
from csb import events as ev
from tests.fakes.samples import T0
from tests.unit.application.world import make_world

AT = T0
OAUTH_EVENTS = [
    ev.OAuthClientRegistered(at=AT, client_id="cid", client_name="Claude", kind="dcr", redirect_uris=("https://x/cb",)),
    ev.AuthorizationGranted(at=AT, grant_id="g1", client_id="cid", scopes=("csb",), resource="https://h/mcp"),
    ev.TokenIssued(at=AT, grant_id="g1", client_id="cid", access_expires_at=AT + timedelta(hours=1)),
    ev.TokenRefreshed(at=AT, grant_id="g1", client_id="cid", access_expires_at=AT + timedelta(hours=1)),
    ev.TokenReuseDetected(at=AT, grant_id="g1", client_id="cid", token_kind="refresh_token"),
    ev.LoginFailed(at=AT, client_id="cid", reason="invalid_code", remote_addr="203.0.113.4"),
    ev.LoginLockedOut(at=AT, scope="client", client_id="cid", locked_until=AT + timedelta(minutes=1), level=1),
    ev.SessionRevoked(at=AT, grant_id=None, client_id=None, count=2, reason="panic"),
    ev.GrantsRevoked(at=AT, reason="panic", count=2),
]


def test_samples_cover_every_oauth_event():
    names = {"OAuthClientRegistered", "AuthorizationGranted", "TokenIssued", "TokenRefreshed", "TokenReuseDetected",
             "LoginFailed", "LoginLockedOut", "SessionRevoked", "GrantsRevoked"}
    assert {type(e) for e in OAUTH_EVENTS} == {t for t in ev.ALL_EVENTS if t.__name__ in names} and len(names) == 9
    assert not any(t.__name__.startswith("Consent") for t in ev.ALL_EVENTS)


@pytest.mark.parametrize("event", OAUTH_EVENTS, ids=lambda e: type(e).__name__)
async def test_oauth_event_audited_exactly_once(tmp_path, event):
    w = make_world(tmp_path)
    await w.bus.publish(event)
    assert w.audited() == [type(event).__name__]
    assert w.audit.records[0].payload["at"] == AT.isoformat()


async def test_off_idle_panic_each_revoke_once_with_their_reason(tmp_path):
    w = make_world(tmp_path)
    await w.bridge.disable(actor="cli")
    w.ssh.on = True
    w.store.write_state({"enabled": True, "panic_locked": False})
    w.clock.advance(120)
    await w.idle.check()
    w2 = make_world(tmp_path)
    await w2.panic.trigger(actor="me")
    assert [c[0] for c in w.oauth.calls] == ["off", "idle"] and w2.oauth.calls == [("panic", "me")]
    assert [(g.reason, g.count) for g in w.events(ev.GrantsRevoked)] == [("off", 3), ("idle", 3)]


async def test_serve_runs_oauth_gc(tmp_path):
    w = make_world(tmp_path)
    calls = []

    async def gc():
        calls.append(1)

    async def nop():
        pass
    d = app.CheckDrift(detect=list, clock=w.clock, bus=w.bus)
    s = app.Serve(cfg=w.cfg, state=w.state, set_state=w.bridge, drift=d, idle=w.idle,
                  start_tunnel=nop, stop_tunnel=nop, disable_ingress=nop, oauth_gc=gc)

    async def server():
        await asyncio.sleep(0.01)
    await s.run(server, lambda: None)
    assert calls == [1]
