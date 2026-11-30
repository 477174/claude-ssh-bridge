"""O3: a TOTP step can be used once; older steps are refused afterwards."""
from __future__ import annotations

import pytest

from tests.integration.test_oauth_support import oauth_stack, pkce

pytestmark = pytest.mark.integration


async def test_same_code_twice_rejected():
    async with oauth_stack(require_cli_consent_for_new_client=False) as st:
        cid = (await st.register()).json()["client_id"]
        _, ch = pkce()
        code = st.code()
        t1, c1, _a = await st.open_login(cid, ch)
        assert (await st.login(t1, c1, code)).status_code == 302
        t2, c2, _b = await st.open_login(cid, ch)
        r = await st.login(t2, c2, code)
        assert r.status_code == 200 and "Invalid code" in r.text


async def test_previous_step_after_current_rejected():
    async with oauth_stack(require_cli_consent_for_new_client=False) as st:
        cid = (await st.register()).json()["client_id"]
        _, ch = pkce()
        prev = st.totp.code_at(st.clock.now())
        st.clock.advance(30)
        t1, c1, _a = await st.open_login(cid, ch)
        assert (await st.login(t1, c1, st.totp.code_at(st.clock.now()))).status_code == 302
        t2, c2, _b = await st.open_login(cid, ch)
        r = await st.login(t2, c2, prev)
        assert r.status_code == 200 and "Invalid code" in r.text


@pytest.mark.parametrize("bad", ["", "12345", "1234567", "abcdef", "１２３４５６", "123 45"])
async def test_malformed_codes_rejected(bad):
    async with oauth_stack(require_cli_consent_for_new_client=False) as st:
        cid = (await st.register()).json()["client_id"]
        _, ch = pkce()
        t, c, _a = await st.open_login(cid, ch)
        r = await st.login(t, c, bad)
        assert r.status_code in (200, 400) and r.status_code != 302
