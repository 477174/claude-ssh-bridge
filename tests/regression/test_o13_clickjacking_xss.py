"""O13: login pages carry anti-framing/CSP headers; attacker-controlled client_name is escaped; no scripts/external assets."""
from __future__ import annotations

import pytest

from tests.integration.test_oauth_support import BASE, form_value, oauth_stack, pkce

pytestmark = pytest.mark.integration


import re

HEADERS = ("content-security-policy", "x-frame-options", "cache-control", "referrer-policy", "x-content-type-options")


def check_headers(r, cfg) -> None:
    assert r.headers["x-frame-options"] == "DENY" and r.headers["cache-control"] == "no-store"
    assert r.headers["referrer-policy"] == "no-referrer" and r.headers["x-content-type-options"] == "nosniff"
    csp = r.headers["content-security-policy"]
    assert "default-src 'none'" in csp and "frame-ancestors 'none'" in csp and "base-uri 'none'" in csp
    assert "script-src" not in csp
    assert "form-action 'self' https://claude.ai" in csp


async def test_headers_on_every_login_response():
    async with oauth_stack() as st:
        cid = (await st.register()).json()["client_id"]
        _, ch = pkce()
        loc = (await st.authorize(cid, challenge=ch)).headers["location"]
        page = await st.http.get(loc)
        check_headers(page, st.cfg)
        txn, csrf = form_value(page.text, "txn"), form_value(page.text, "csrf")
        check_headers(await st.login(txn, csrf, "000000"), st.cfg)  # invalid code re-render
        check_headers(await st.http.get(f"{BASE}/login", params={"txn": "unknown"}), st.cfg)  # error page
        ok = await st.login(txn, csrf, st.code())  # wait page
        check_headers(ok, st.cfg)
        check_headers(await st.http.get(f"{BASE}/login/wait", params={"txn": txn, "csrf": csrf}), st.cfg)


async def test_loopback_origins_only_in_csp_when_enabled():
    async with oauth_stack() as st:
        r = await st.http.get(f"{BASE}/login", params={"txn": "x"})
        assert "127.0.0.1" not in r.headers["content-security-policy"]
    async with oauth_stack(allow_loopback_redirects=True) as st:
        r = await st.http.get(f"{BASE}/login", params={"txn": "x"})
        assert "http://127.0.0.1:*" in r.headers["content-security-policy"]


async def test_client_name_is_escaped_and_page_is_inert():
    evil = '<script>alert(1)</script><img src="https://evil.example/x">'
    async with oauth_stack() as st:
        cid = (await st.register(name=evil)).json()["client_id"]
        _, ch = pkce()
        _t, _c, html = await st.open_login(cid, ch)
        assert "<script" not in html.lower() and "<img" not in html.lower()
        assert "&lt;script&gt;" in html
        assert not re.search(r'(src|href)="https?://', html) and "<link" not in html and "<iframe" not in html
