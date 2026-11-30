"""O12: login POST requires the per-txn csrf token."""
from __future__ import annotations

import pytest

from tests.integration.test_oauth_support import BASE, oauth_stack, pkce

pytestmark = pytest.mark.integration


async def test_missing_wrong_csrf_rejected():
    async with oauth_stack(require_cli_consent_for_new_client=False) as st:
        cid = (await st.register()).json()["client_id"]
        _, ch = pkce()
        txn, csrf, _h = await st.open_login(cid, ch)
        good = st.code()
        r = await st.http.post(f"{BASE}/login", data={"txn": txn, "code": good})
        assert r.status_code == 400
        r = await st.login(txn, "x" * len(csrf), good)
        assert r.status_code == 400
        r = await st.login(txn, "", good)
        assert r.status_code == 400
        # nothing was consumed: the right csrf still works with the same code
        assert (await st.login(txn, csrf, good)).status_code == 302


async def test_unknown_txn_and_oversized_or_wrong_content_type():
    async with oauth_stack() as st:
        assert (await st.login("nope", "nope", "123456")).status_code == 400
        r = await st.http.post(f"{BASE}/login", content=b"txn=a&csrf=b&code=" + b"1" * 5000,
                               headers={"content-type": "application/x-www-form-urlencoded"})
        assert r.status_code == 400
        r = await st.http.post(f"{BASE}/login", json={"txn": "a", "csrf": "b", "code": "1"})
        assert r.status_code == 400


async def test_csrf_not_reusable_across_txns():
    async with oauth_stack(require_cli_consent_for_new_client=False) as st:
        cid = (await st.register()).json()["client_id"]
        _, ch = pkce()
        _t1, c1, _a = await st.open_login(cid, ch)
        t2, _c2, _b = await st.open_login(cid, ch)
        assert (await st.login(t2, c1, st.code())).status_code == 400
