"""O14: no token/code/TOTP bytes in logs, events or error pages."""
from __future__ import annotations

import pytest

from tests.integration.test_oauth_support import BASE, CB, oauth_stack, pkce

pytestmark = pytest.mark.integration


import logging


async def test_no_secrets_in_logs_events_or_pages(caplog):
    caplog.set_level(logging.DEBUG)
    async with oauth_stack() as st:
        cid = (await st.register()).json()["client_id"]
        v, ch = pkce()
        txn, csrf, html = await st.open_login(cid, ch)
        assert "consent" not in html.lower()
        good = st.code()
        bad = "000000" if good != "000000" else "111111"
        bad_page = await st.login(txn, csrf, bad)
        assert bad not in bad_page.text.replace(txn, "").replace(csrf, "")
        r = await st.login(txn, csrf, good)
        assert good not in r.text and r.status_code == 302
        from urllib.parse import parse_qs, urlparse
        code = parse_qs(urlparse(r.headers["location"]).query)["code"][0]
        tok = (await st.token(grant_type="authorization_code", code=code, client_id=cid, redirect_uri=CB, code_verifier=v)).json()
        await st.mcp(tok["access_token"])
        secrets_ = [code, tok["access_token"], tok["refresh_token"], good, bad, v, csrf]
        # the test's own browser (httpx client) logs the URLs it requests; only server/app-side logs are in scope
        server_logs = "\n".join(rec.getMessage() for rec in caplog.records if not rec.name.startswith(("httpx", "httpcore")))
        blob = server_logs + "\n".join(repr(e) for e in st.bus.published)
        for s in secrets_:
            assert s not in blob, "secret leaked"
