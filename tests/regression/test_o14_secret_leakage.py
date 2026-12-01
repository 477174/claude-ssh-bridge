"""O14: no token/code/TOTP/consent-code bytes in logs, events or error pages."""
from __future__ import annotations

import pytest

from tests.integration.test_oauth_support import BASE, CB, oauth_stack, pkce, wait_url

pytestmark = pytest.mark.integration


import logging
import re


async def test_no_secrets_in_logs_events_or_pages(caplog):
    caplog.set_level(logging.DEBUG)
    async with oauth_stack() as st:
        cid = (await st.register()).json()["client_id"]
        v, ch = pkce()
        txn, csrf, html = await st.open_login(cid, ch)
        consent = re.search(r"csb consent ([A-Z0-9]{4}-[A-Z0-9]{4})", html).group(1)
        good = st.code()
        bad = "000000" if good != "000000" else "111111"
        bad_page = await st.login(txn, csrf, bad)
        assert bad not in bad_page.text.replace(txn, "").replace(csrf, "")
        wait = await st.login(txn, csrf, good)
        assert good not in wait.text
        await st.svc.approve_consent(consent, actor="test")
        assert csrf not in wait.text and txn not in wait.text  # no csrf/txn in the wait URL
        assert (await st.http.get(f"{BASE}/login/wait", params={"txn": txn, "csrf": csrf})).status_code == 400  # old form rejected
        r = await st.http.get(wait_url(wait.text))
        from urllib.parse import parse_qs, urlparse
        code = parse_qs(urlparse(r.headers["location"]).query)["code"][0]
        tok = (await st.token(grant_type="authorization_code", code=code, client_id=cid, redirect_uri=CB, code_verifier=v)).json()
        await st.mcp(tok["access_token"])
        secrets_ = [code, tok["access_token"], tok["refresh_token"], good, bad, consent, v, csrf]
        # the test's own browser (httpx client) logs the URLs it requests; only server/app-side logs are in scope
        server_logs = "\n".join(rec.getMessage() for rec in caplog.records if not rec.name.startswith(("httpx", "httpcore")))
        blob = server_logs + "\n".join(repr(e) for e in st.bus.published)
        for s in secrets_:
            assert s not in blob, "secret leaked"
        assert consent not in repr(st.bus.published)
