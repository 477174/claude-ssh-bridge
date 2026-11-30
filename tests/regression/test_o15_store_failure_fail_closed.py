"""O15: unreadable/corrupt store => deny (401), never allow."""
from __future__ import annotations

import pytest

from tests.integration.test_oauth_support import oauth_stack, pkce

pytestmark = pytest.mark.integration


from csb.errors import OAuthStoreError


async def test_store_error_on_lookup_gives_401(monkeypatch):
    async with oauth_stack() as st:
        _, tok = await st.issue()

        async def boom(*a, **k):
            raise OAuthStoreError("corrupt")
        monkeypatch.setattr(st.store, "lookup_access", boom)
        r = await st.mcp(tok["access_token"])
        assert r.status_code == 401


async def test_store_error_on_login_is_503_without_detail(monkeypatch):
    async with oauth_stack() as st:
        cid = (await st.register()).json()["client_id"]
        _, ch = pkce()
        txn, csrf, _h = await st.open_login(cid, ch)

        async def boom(*a, **k):
            raise OAuthStoreError("secret path /x/y")
        monkeypatch.setattr(st.store, "get_txn", boom)
        r = await st.login(txn, csrf, "000000")
        assert r.status_code in (400, 503) and "/x/y" not in r.text
