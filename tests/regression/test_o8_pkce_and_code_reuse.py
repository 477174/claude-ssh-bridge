"""O8: PKCE S256 mandatory; wrong verifier; single-use codes (reuse revokes the grant); expiry."""
from __future__ import annotations

import pytest

from tests.integration.test_oauth_support import CB, oauth_stack, pkce

pytestmark = pytest.mark.integration


def _no_login(r) -> None:
    loc = r.headers.get("location", "")
    assert "/login" not in loc and (r.status_code == 400 or "error=" in loc), (r.status_code, loc)


async def test_missing_challenge_rejected():
    async with oauth_stack() as st:
        cid = (await st.register()).json()["client_id"]
        _no_login(await st.authorize(cid, challenge=None))


async def test_plain_or_missing_method_rejected():
    async with oauth_stack() as st:
        cid = (await st.register()).json()["client_id"]
        v, ch = pkce()
        _no_login(await st.authorize(cid, challenge=v, method="plain"))
        _no_login(await st.authorize(cid, challenge=ch, method=None))


async def test_wrong_verifier():
    async with oauth_stack() as st:
        cid = (await st.register()).json()["client_id"]
        _, ch = pkce()
        code = await st.full_login(cid, ch)
        r = await st.token(grant_type="authorization_code", code=code, client_id=cid, redirect_uri=CB, code_verifier=pkce()[0])
        assert r.status_code == 400 and r.json()["error"] == "invalid_grant"


async def test_code_bound_to_client_and_redirect():
    async with oauth_stack() as st:
        cid = (await st.register()).json()["client_id"]
        other = (await st.register(name="Other")).json()["client_id"]
        v, ch = pkce()
        code = await st.full_login(cid, ch)
        r = await st.token(grant_type="authorization_code", code=code, client_id=other, redirect_uri=CB, code_verifier=v)
        assert r.status_code == 400
        r = await st.token(grant_type="authorization_code", code=code, client_id=cid, redirect_uri="https://evil.example/cb", code_verifier=v)
        assert r.status_code == 400


async def test_code_reuse_revokes_grant():
    async with oauth_stack() as st:
        cid = (await st.register()).json()["client_id"]
        v, ch = pkce()
        code = await st.full_login(cid, ch)
        form = {"grant_type": "authorization_code", "code": code, "client_id": cid, "redirect_uri": CB, "code_verifier": v}
        first = await st.token(**form)
        assert first.status_code == 200
        assert (await st.mcp(first.json()["access_token"])).status_code == 200
        second = await st.token(**form)
        assert second.status_code == 400 and second.json()["error"] == "invalid_grant"
        assert (await st.mcp(first.json()["access_token"])).status_code == 401
        assert (await st.token(grant_type="refresh_token", refresh_token=first.json()["refresh_token"], client_id=cid)).status_code == 400


async def test_expired_code():
    async with oauth_stack() as st:
        cid = (await st.register()).json()["client_id"]
        v, ch = pkce()
        code = await st.full_login(cid, ch)
        st.clock.advance(st.cfg.auth.builtin.auth_code_ttl_s + 1)
        r = await st.token(grant_type="authorization_code", code=code, client_id=cid, redirect_uri=CB, code_verifier=v)
        assert r.status_code == 400 and r.json()["error"] == "invalid_grant"
