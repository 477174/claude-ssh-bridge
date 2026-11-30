"""Subscribers (audit + notifier) for the 9 OAuth events, panic / off hooks, Serve gc, redaction."""
import asyncio
from datetime import timedelta

import pytest

from csb import application as app
from csb import events as ev
from csb.application.oauth_service import OAuthServiceImpl
from csb.errors import CsbError
from tests.fakes.oauth_small import FakeClientMetadataFetcher, FakeTotpVerifier
from tests.fakes.oauth_store import FakeOAuthStore
from tests.fakes.samples import T0
from tests.unit.application.test_oauth_world import HOST, W, make_cfg
from tests.unit.application.world import make_world as make_core

AT = T0
OAUTH_EVENTS = [
    ev.OAuthClientRegistered(at=AT, client_id="cid", client_name="Claude", kind="dcr", redirect_uris=("https://x/cb",)),
    ev.AuthorizationGranted(at=AT, grant_id="g1", client_id="cid", scopes=("csb",), resource="https://h/mcp", consent="cli"),
    ev.TokenIssued(at=AT, grant_id="g1", client_id="cid", access_expires_at=AT + timedelta(hours=1)),
    ev.TokenRefreshed(at=AT, grant_id="g1", client_id="cid", access_expires_at=AT + timedelta(hours=1)),
    ev.TokenReuseDetected(at=AT, grant_id="g1", client_id="cid", token_kind="refresh_token"),
    ev.LoginFailed(at=AT, client_id="cid", reason="invalid_code", remote_addr="203.0.113.4"),
    ev.LoginLockedOut(at=AT, scope="client", client_id="cid", locked_until=AT + timedelta(minutes=1), level=1),
    ev.SessionRevoked(at=AT, grant_id=None, client_id=None, count=2, reason="panic"),
    ev.ConsentRequested(at=AT, consent_request_id="rq", client_name="Claude", created_at=AT, expires_at=AT + timedelta(minutes=5)),
    ev.ConsentDenied(at=AT, client_id="cid", actor="uid:1"),
]


def test_samples_cover_every_oauth_event():
    oauth = {t for t in ev.ALL_EVENTS if t.__name__ in {"OAuthClientRegistered", "AuthorizationGranted", "TokenIssued", "TokenRefreshed",
                                                       "TokenReuseDetected", "LoginFailed", "LoginLockedOut", "SessionRevoked", "ConsentRequested", "ConsentDenied"}}
    assert {type(e) for e in OAUTH_EVENTS} == oauth and len(oauth) == 10


@pytest.mark.parametrize("event", OAUTH_EVENTS, ids=lambda e: type(e).__name__)
async def test_oauth_event_audited_exactly_once(tmp_path, event):
    w = make_core(tmp_path)
    await w.bus.publish(event)
    assert w.audited() == [type(event).__name__]
    assert w.audit.records[0].payload["at"] == AT.isoformat()


@pytest.mark.parametrize("event,prio", [
    (OAUTH_EVENTS[0], "default"), (OAUTH_EVENTS[1], "default"), (OAUTH_EVENTS[4], "high"),
    (OAUTH_EVENTS[6], "high"), (OAUTH_EVENTS[7], "high"), (OAUTH_EVENTS[8], "high"),
], ids=lambda x: type(x).__name__ if not isinstance(x, str) else x)
async def test_notifies(tmp_path, event, prio):
    w = make_core(tmp_path)
    await w.bus.publish(event)
    assert [n.priority for n in w.notifier.sent] == [prio]


@pytest.mark.parametrize("event", [OAUTH_EVENTS[2], OAUTH_EVENTS[3], OAUTH_EVENTS[5]], ids=lambda e: type(e).__name__)
async def test_no_notification_for_routine_events(tmp_path, event):
    w = make_core(tmp_path)
    await w.bus.publish(event)
    assert w.notifier.sent == []


async def test_session_revoked_cli_not_notified(tmp_path):
    w = make_core(tmp_path)
    await w.bus.publish(ev.SessionRevoked(at=AT, grant_id="g", client_id="c", count=1, reason="cli"))
    assert w.notifier.sent == []


async def test_notification_sanitises_client_name_and_hides_consent_code(tmp_path):
    w = make_core(tmp_path)
    await w.bus.publish(ev.ConsentRequested(at=AT, consent_request_id="rq", client_name="evil\nname" + "x" * 500,
                                            created_at=AT, expires_at=AT))
    (n,) = w.notifier.sent
    assert "csb consent" in n.body and "\nname" not in n.body and len(n.body) < 400


def oauth_on(w, **builtin):
    """OAuthServiceImpl on the core World's audited bus/clock."""
    cfg = make_cfg(**builtin)
    store, totp = FakeOAuthStore(), FakeTotpVerifier()
    totp.enrol(label="csb", account=HOST)
    totp.mark_confirmed()
    svc = OAuthServiceImpl(cfg, store, totp, FakeClientMetadataFetcher(), w.bus, w.clock)
    return W(svc, store, totp, FakeClientMetadataFetcher(), w.inner, w.clock, cfg)


async def test_end_to_end_events_reach_audit_and_notifier(tmp_path):
    w = make_core(tmp_path)
    o = oauth_on(w)
    await o.tokens()
    names = w.audited()
    assert names == ["OAuthClientRegistered", "ConsentRequested", "AuthorizationGranted", "TokenIssued"]
    assert [n.title for n in w.notifier.sent] == ["csb new OAuth client", "csb consent requested", "csb session authorized"]


async def test_audit_and_notifications_never_contain_secrets(tmp_path):
    w = make_core(tmp_path)
    o = oauth_on(w)
    c, tok = await o.tokens()
    new = await o.svc.refresh(c.client_id, tok.refresh_token, ())
    code = o.code()
    txn = await o.begin(c)
    secrets_ = [tok.access_token, tok.refresh_token, new.access_token, new.refresh_token, txn.consent_code, txn.csrf, txn.txn_id, code, o.totp._secret]
    blob = repr([r.payload for r in w.audit.records]) + repr(w.notifier.sent)
    assert all(s and s not in blob for s in secrets_)


# ---------------- panic / off
def panic_with(w, svc):
    return app.Panic(store=w.store, clock=w.clock, bus=w.bus, tunnel=w.tunnel, hostname=w.cfg.tunnel.hostname,
                     cancel_pending=w.decide.cancel_all, revoke_key=lambda: None, aliases=(), oauth=svc)


async def test_panic_revokes_all_grants(tmp_path):
    w = make_core(tmp_path)
    o = oauth_on(w, max_active_grants=10)
    _, _t1 = await o.tokens()
    _, _t2 = await o.tokens()
    rep = await panic_with(w, o.svc).trigger(actor="me")
    assert not rep.warnings and await o.svc.list_sessions() == []
    e = o.events(ev.SessionRevoked)[-1]
    assert e.reason == "panic" and e.count == 2 and e.actor == "me"
    assert [n.priority for n in w.notifier.sent if "revoked" in n.title] == ["high"]


async def test_panic_survives_oauth_failure(tmp_path):
    w = make_core(tmp_path)
    o = oauth_on(w)

    async def boom(*a, **k):
        raise OSError("db locked")
    o.svc.revoke_all = boom
    rep = await panic_with(w, o.svc).trigger()
    assert any("OAuth" in x for x in rep.warnings) and w.store.read_state()["panic_locked"] and w.events(ev.PanicTriggered)


def bridge_with(w, svc, on_off):
    return app.SetBridgeState(store=w.store, clock=w.clock, bus=w.bus, tunnel=w.tunnel, hostname=w.cfg.tunnel.hostname,
                              cancel_pending=w.decide.cancel_all, oauth=svc, revoke_grants_on_off=on_off)


async def test_off_keeps_grants_by_default_and_revokes_when_configured(tmp_path):
    w = make_core(tmp_path)
    o = oauth_on(w)
    _, tok = await o.tokens()
    await bridge_with(w, o.svc, False).disable()
    assert await o.svc.verify_access(tok.access_token)
    await bridge_with(w, o.svc, True).disable(actor="idle")
    assert await o.svc.list_sessions() == []
    e = o.events(ev.SessionRevoked)[-1]
    assert e.reason == "off" and e.actor == "idle"


async def test_off_revoke_failure_still_disables_then_raises(tmp_path):
    w = make_core(tmp_path)
    o = oauth_on(w)

    async def boom(*a, **k):
        raise OSError("db locked")
    o.svc.revoke_all = boom
    with pytest.raises(CsbError):
        await bridge_with(w, o.svc, True).disable()
    assert w.store.read_state()["enabled"] is False and w.events(ev.BridgeDisabled)


async def test_existing_defaults_unchanged(tmp_path):
    w = make_core(tmp_path)
    await w.bridge.disable()
    await w.panic.trigger()


# ---------------- serve gc
async def test_serve_runs_oauth_gc(tmp_path):
    w = make_core(tmp_path)
    calls = []

    async def gc():
        calls.append(1)

    async def nop():
        pass
    d = app.CheckDrift(detect=list, clock=w.clock, bus=w.bus)
    s = app.Serve(cfg=w.cfg, state=w.state, set_state=w.bridge, drift=d, execute=w.execute, idle=w.idle,
                  start_tunnel=nop, stop_tunnel=nop, disable_ingress=nop, oauth_gc=gc)

    async def server():
        await asyncio.sleep(0.01)
    await s.run(server, lambda: None)
    assert calls == [1]
