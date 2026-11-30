import asyncio
from datetime import timedelta

from hypothesis import given, settings
from hypothesis import strategies as st

from csb import events as ev
from csb.application.oauth_service import OAuthServiceImpl
from csb.domain import totp
from tests.unit.application.test_oauth_world import make_world

NOCONSENT = {"require_cli_consent_for_new_client": False, "max_active_grants": 50}


def bad_code(w) -> str:
    at = w.clock.now()
    valid = {totp.hotp(totp.from_b32(w.totp._secret), s) for s in range(totp.step_at(at) - 2, totp.step_at(at) + 3)}
    return next(f"{i:06d}" for i in range(10**6) if f"{i:06d}" not in valid)


class CountingTotp:
    def __init__(self, inner):
        self.inner, self.calls = inner, 0

    def __getattr__(self, n):
        return getattr(self.inner, n)

    def match(self, *a, **k):
        self.calls += 1
        return self.inner.match(*a, **k)


async def fail_n(w, txn, n):
    return [await w.login(txn, bad_code(w)) for _ in range(n)]


async def test_client_lockout_after_max_failures_publishes_once_after_persist():
    w = make_world(lockout={"client_max_failures": 3, "global_max_failures": 50}, **NOCONSENT)
    seen = []

    async def h(e):
        seen.append(await w.store.get_lockout(f"client:{e.client_id}"))
    w.bus.subscribe(ev.LoginLockedOut, h)
    t = await w.begin()
    rs = await fail_n(w, t, 3)
    assert [r.status for r in rs] == ["invalid_code"] * 3
    (e,) = w.events(ev.LoginLockedOut)
    assert e.scope == "client" and e.client_id == t.client_id and e.level == 1
    assert e.locked_until == w.clock.now() + timedelta(seconds=60) and seen[0].locked_until == e.locked_until
    assert len(w.events(ev.LoginFailed)) == 3


async def test_locked_attempt_never_evaluates_totp_even_with_valid_code():
    w = make_world(lockout={"client_max_failures": 2, "global_max_failures": 50}, **NOCONSENT)
    t = await w.begin()
    await fail_n(w, t, 2)
    spy = CountingTotp(w.totp)
    w.svc._totp = spy
    r = await w.login(t, w.code())
    assert r.status == "locked" and 1 <= r.retry_after_s <= 60 and spy.calls == 0
    assert w.events(ev.LoginFailed)[-1].reason == "locked"
    w.clock.advance(61)
    assert (await w.login(t)).status == "redirect"


async def test_lock_is_per_client_but_global_blocks_everyone():
    w = make_world(lockout={"client_max_failures": 2, "global_max_failures": 4}, **NOCONSENT)
    c1, c2 = await w.dcr(), await w.dcr()
    t1, t2, t3 = await w.begin(c1), await w.begin(c2), await w.begin(c2)
    await fail_n(w, t1, 2)  # client c1 locked; global at 2/4
    assert (await w.login(t1)).status == "locked"
    assert (await fail_n(w, t2, 1))[0].status == "invalid_code"  # c2 still evaluated
    await fail_n(w, t3, 1)  # 4th global failure
    scopes = sorted(e.scope for e in w.events(ev.LoginLockedOut))
    assert scopes == ["client", "client", "global"]  # c1 + c2 client locks, then the 4th global failure
    assert (await w.login(t3, w.code())).status == "locked"  # global lock blocks a valid code for any client


async def test_exponential_level_and_survives_service_rebuild():
    w = make_world(lockout={"client_max_failures": 1, "global_max_failures": 50, "base_s": 60}, **NOCONSENT)
    t = await w.begin()
    await fail_n(w, t, 1)
    w.clock.advance(61)
    await fail_n(w, t, 1)
    levels = [(e.level, e.locked_until) for e in w.events(ev.LoginLockedOut)]
    assert [lv for lv, _ in levels] == [1, 2] and levels[1][1] == w.clock.now() + timedelta(seconds=120)
    w.svc = OAuthServiceImpl(w.cfg, w.store, w.totp, w.fetcher, w.bus, w.clock)  # restart
    assert (await w.login(t, w.code())).status == "locked"


async def test_success_resets_failures_and_level():
    w = make_world(lockout={"client_max_failures": 3, "global_max_failures": 50}, **NOCONSENT)
    t = await w.begin()
    await fail_n(w, t, 2)
    assert (await w.login(t)).status == "redirect"
    for k in ("global", f"client:{t.client_id}"):
        s = await w.store.get_lockout(k)
        assert s.failures == () and s.level == 0 and s.locked_until is None


async def test_unlock_clears():
    w = make_world(lockout={"client_max_failures": 1, "global_max_failures": 50}, **NOCONSENT)
    t = await w.begin()
    await fail_n(w, t, 1)
    assert (await w.login(t, w.code())).status == "locked"
    await w.svc.unlock()
    assert (await w.login(t)).status == "redirect"


async def test_csrf_and_expired_do_not_count_as_failures():
    w = make_world(lockout={"client_max_failures": 1, "global_max_failures": 1}, **NOCONSENT)
    t = await w.begin()
    for _ in range(3):
        await w.svc.submit_login(txn_id=t.txn_id, csrf="bad", code=w.code(), remote_addr=None)
        await w.svc.submit_login(txn_id="ghost", csrf="x", code="000000", remote_addr=None)
    assert not w.events(ev.LoginLockedOut) and (await w.login(t)).status == "redirect"


@settings(max_examples=25, deadline=None)
@given(n=st.integers(1, 12), maxf=st.integers(1, 5))
def test_property_locked_iff_failures_reach_max(n, maxf):
    async def go():
        w = make_world(lockout={"client_max_failures": maxf, "global_max_failures": 100}, **NOCONSENT)
        t = await w.begin()
        statuses = []
        for _ in range(n):
            statuses.append((await w.login(t, bad_code(w))).status)
        # first `maxf` attempts are evaluated; afterwards all are locked (clock never advances)
        assert statuses == ["invalid_code"] * min(n, maxf) + ["locked"] * max(0, n - maxf)
        assert len(w.events(ev.LoginLockedOut)) == (1 if n >= maxf else 0)
    asyncio.run(go())
