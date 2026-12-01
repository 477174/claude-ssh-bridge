"""H12: revoke client deletes registration (+ txns, unconsumed codes) even without grants; clients/stale listing."""
from __future__ import annotations

from dataclasses import replace
from datetime import timedelta

import pytest

from csb import events as ev
from csb.errors import SessionNotFoundError
from tests.contract.suites.oauth_store import code as mkcode
from tests.unit.application.test_oauth_world import make_world


async def test_h12_revoke_client_no_grants():
    w = make_world()
    c = await w.dcr()
    assert await w.svc.revoke(c.client_id, actor="t") == 0
    assert await w.store.get_client(c.client_id) is None
    (e,) = w.events(ev.SessionRevoked)
    assert e.reason == "client_deleted" and e.count == 0 and e.client_id == c.client_id
    with pytest.raises(SessionNotFoundError):
        await w.svc.revoke(c.client_id, actor="t")


async def test_h12_revoke_client_by_unique_prefix():
    w = make_world()
    c = await w.dcr()
    assert await w.svc.revoke(c.client_id[:8], actor="t") == 0
    assert await w.store.list_clients() == []


async def test_h12_revoke_client_clears_txns_codes():
    w = make_world(require_cli_consent_for_new_client=False)
    c = await w.dcr()
    other = await w.dcr(name="o")
    await w.begin(c)
    await w.begin(other)
    k = mkcode("k")
    await w.store.put_code(replace(k, client_id=c.client_id, expires_at=w.clock.now() + timedelta(seconds=60)))
    await w.svc.revoke(c.client_id, actor="t")
    assert [t.client_id for t in w.store.txns.values()] == [other.client_id]
    assert not [x for x in w.store.codes.values() if x.client_id == c.client_id]


async def test_h12_revoke_client_with_grants_counts_and_revokes():
    w = make_world(max_active_grants=10, require_cli_consent_for_new_client=False)
    c, _t = await w.tokens()
    assert await w.svc.revoke(c.client_id, actor="t") == 1
    assert await w.store.get_client(c.client_id) is None
    assert w.events(ev.SessionRevoked)[-1].reason == "client_deleted"


async def test_h12_sessions_lists_grantless_clients():
    w = make_world(max_active_grants=10, require_cli_consent_for_new_client=False)
    g, _ = await w.tokens()
    lone = await w.dcr(name="lone")
    rows = {r.client_id: r for r in await w.svc.list_clients()}
    assert rows[lone.client_id].grants == 0 and rows[g.client_id].grants == 1
    assert rows[g.client_id].last_grant_at is not None


async def test_h12_clients_stale():
    w = make_world(max_active_grants=10, require_cli_consent_for_new_client=False)
    used, _ = await w.tokens()
    old = await w.dcr(name="old")
    w.clock.advance(3601)
    young = await w.dcr(name="young")
    stale = await w.svc.list_clients(stale_only=True)
    assert [r.client_id for r in stale] == [old.client_id] and young.client_id not in {r.client_id for r in stale}
    assert await w.svc.revoke_stale_clients(actor="t") == 1
    assert {c.client_id for c in await w.store.list_clients()} == {used.client_id, young.client_id}


async def test_h12_revoke_client_deletes_registration_frees_slot():
    w = make_world(max_clients=1)
    c = await w.dcr()
    await w.svc.revoke(c.client_id, actor="t")
    assert await w.dcr(name="again")
