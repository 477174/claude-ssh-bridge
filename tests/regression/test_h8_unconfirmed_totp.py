"""H8: login is refused until the TOTP enrolment is confirmed (no evaluation, no lockout accounting, no event)."""
from __future__ import annotations

import pytest

from csb import events as ev
from csb.errors import TotpNotEnrolledError
from tests.integration.test_oauth_support import oauth_stack, pkce
from tests.unit.application.test_oauth_world import make_world


async def test_h8_unconfirmed_totp_refused():
    w = make_world(enrol=False, require_cli_consent_for_new_client=False)
    w.totp.enrol(label="csb", account="h")  # enrolled, NOT confirmed
    txn = await w.begin()
    claimed: list[int] = []
    orig = w.store.claim_totp_step

    async def spy(step):
        claimed.append(step)
        return await orig(step)
    w.store.claim_totp_step = spy  # type: ignore[method-assign]
    w.totp.match = lambda *a, **k: pytest.fail("TOTP evaluated")  # type: ignore[method-assign]
    with pytest.raises(TotpNotEnrolledError):
        await w.svc.submit_login(txn_id=txn.txn_id, csrf=txn.csrf, code="123456", remote_addr=None)
    assert claimed == [] and not w.events(ev.LoginFailed) and not w.events(ev.LoginLockedOut)
    assert (await w.store.get_lockout("global")).failures == ()


async def test_h8_confirmed_totp_works():
    w = make_world(require_cli_consent_for_new_client=False)
    _c, code = await w.full_login()
    assert code


async def test_h8_http_503_when_unconfirmed():
    async with oauth_stack(require_cli_consent_for_new_client=False) as st:
        st.totp.enrol(label="csb", account="h")  # reset to unconfirmed
        cid = (await st.register()).json()["client_id"]
        _, ch = pkce()
        txn, csrf, _h = await st.open_login(cid, ch)
        r = await st.login(txn, csrf, "123456")
        assert r.status_code == 503 and "csb auth totp confirm" in r.text
