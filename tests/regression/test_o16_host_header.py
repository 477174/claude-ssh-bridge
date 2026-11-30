"""O16: Host check applies before every route, including public OAuth paths."""
from __future__ import annotations

import pytest

from tests.integration.test_oauth_support import BASE, oauth_stack

pytestmark = pytest.mark.integration


@pytest.mark.parametrize("path", ["/mcp", "/login", "/login/wait", "/authorize", "/token", "/register", "/revoke",
                                  "/.well-known/oauth-authorization-server", "/.well-known/oauth-protected-resource/mcp"])
@pytest.mark.parametrize("host", ["evil.example", "csb.example.com.evil.example", ""])
async def test_bad_host_421(path, host):
    async with oauth_stack() as st:
        r = await st.http.get(f"{BASE}{path}", headers={"Host": host})
        assert r.status_code == 421


async def test_good_hosts_pass_host_check():
    async with oauth_stack() as st:
        for h in ("csb.example.com", "127.0.0.1:8765", "localhost"):
            r = await st.http.get(f"{BASE}/.well-known/oauth-authorization-server", headers={"Host": h})
            assert r.status_code == 200
