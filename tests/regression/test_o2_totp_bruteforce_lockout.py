"""O2: TOTP brute force => lockout; locked attempts never evaluate the TOTP."""
from __future__ import annotations

import pytest

from tests.integration.test_oauth_support import oauth_stack, pkce

pytestmark = pytest.mark.integration


async def test_lockout_after_failures_blocks_valid_code():
    async with oauth_stack(require_cli_consent_for_new_client=False) as st:
        cid = (await st.register()).json()["client_id"]
        _, ch = pkce()
        txn, csrf, _h = await st.open_login(cid, ch)
        max_f = st.cfg.auth.builtin.lockout.client_max_failures
        good = st.code()
        bad = "000000" if good != "000000" else "111111"
        for _ in range(max_f):
            r = await st.login(txn, csrf, bad)
            assert r.status_code == 200 and "Invalid code" in r.text
        r = await st.login(txn, csrf, good)
        assert r.status_code == 429 and int(r.headers["retry-after"]) > 0
        # still locked later within the window, and a new txn of the same client is locked too
        txn2, csrf2, _h2 = await st.open_login(cid, ch)
        r = await st.login(txn2, csrf2, good)
        assert r.status_code == 429


async def test_lockout_expires_and_login_works_again():
    async with oauth_stack(require_cli_consent_for_new_client=False) as st:
        cid = (await st.register()).json()["client_id"]
        _, ch = pkce()
        txn, csrf, _h = await st.open_login(cid, ch)
        for _ in range(st.cfg.auth.builtin.lockout.client_max_failures):
            await st.login(txn, csrf, "000001")
        st.clock.advance(st.cfg.auth.builtin.lockout.base_s + 1)
        r = await st.login(txn, csrf, st.code(advance=0))
        assert r.status_code == 302
