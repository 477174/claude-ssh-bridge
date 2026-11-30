"""O10: refresh rotation, reuse detection (family revoked), grace, absolute session expiry."""
from __future__ import annotations

import pytest

from tests.integration.test_oauth_support import BASE, oauth_stack, pkce

pytestmark = pytest.mark.integration


async def _refresh(st, cid, rt):
    return await st.token(grant_type="refresh_token", refresh_token=rt, client_id=cid)


async def test_reuse_revokes_family():
    async with oauth_stack(refresh_reuse_grace_s=0) as st:
        cid, t1 = await st.issue()
        t2 = (await _refresh(st, cid, t1["refresh_token"])).json()
        assert (await _refresh(st, cid, t1["refresh_token"])).status_code == 400
        assert (await _refresh(st, cid, t2["refresh_token"])).status_code == 400
        assert (await st.mcp(t2["access_token"])).status_code == 401


async def test_reuse_within_grace_rejected_but_family_survives():
    async with oauth_stack(refresh_reuse_grace_s=10) as st:
        cid, t1 = await st.issue()
        t2 = (await _refresh(st, cid, t1["refresh_token"])).json()
        assert (await _refresh(st, cid, t1["refresh_token"])).status_code == 400
        assert (await st.mcp(t2["access_token"])).status_code == 200
        assert (await _refresh(st, cid, t2["refresh_token"])).status_code == 200


async def test_refresh_of_other_client_rejected():
    async with oauth_stack() as st:
        _, t1 = await st.issue()
        other = (await st.register(name="Other")).json()["client_id"]
        assert (await _refresh(st, other, t1["refresh_token"])).status_code == 400


async def test_session_past_max_age_is_invalid_grant():
    async with oauth_stack() as st:
        cid, t1 = await st.issue()
        st.clock.advance(st.cfg.auth.builtin.session_max_age_days * 86400 + 1)
        r = await _refresh(st, cid, t1["refresh_token"])
        assert r.status_code == 400 and r.json()["error"] == "invalid_grant"
        assert (await st.mcp(t1["access_token"])).status_code == 401


async def test_expired_login_session():
    async with oauth_stack() as st:
        cid = (await st.register()).json()["client_id"]
        _, ch = pkce()
        txn, csrf, _h = await st.open_login(cid, ch)
        st.clock.advance(st.cfg.auth.builtin.login_ttl_s + 1)
        assert (await st.login(txn, csrf, st.code(advance=0))).status_code == 400
        assert (await st.http.get(f"{BASE}/login", params={"txn": txn})).status_code == 400
