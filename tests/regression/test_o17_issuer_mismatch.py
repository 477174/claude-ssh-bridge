"""O17: metadata issuer/resource are derived exactly from the public https host; iss in the redirect; https-only issuer."""
from __future__ import annotations

import pytest

from tests.integration.test_oauth_support import BASE, MCP_URL, oauth_stack, pkce

pytestmark = pytest.mark.integration


from csb.adapters.oauth_http import build_oauth_routes
from csb.errors import ConfigError


async def test_issuer_exact_and_endpoints_under_issuer():
    async with oauth_stack() as st:
        m = (await st.http.get(f"{BASE}/.well-known/oauth-authorization-server")).json()
        assert m["issuer"] == BASE  # no trailing slash (RFC 8414 §3.3 exact comparison)
        for k in ("authorization_endpoint", "token_endpoint", "registration_endpoint", "revocation_endpoint"):
            assert m[k].startswith(BASE + "/")
        prm = (await st.http.get(f"{BASE}/.well-known/oauth-protected-resource/mcp")).json()
        assert prm["resource"] == MCP_URL and prm["authorization_servers"] == [m["issuer"]]


async def test_dcr_disabled_hides_registration():
    async with oauth_stack(allow_dcr=False) as st:
        m = (await st.http.get(f"{BASE}/.well-known/oauth-authorization-server")).json()
        assert "registration_endpoint" not in m
        assert (await st.http.post(f"{BASE}/register", json={})).status_code in (401, 404, 405)


async def test_redirect_carries_iss():
    async with oauth_stack() as st:
        cid = (await st.register()).json()["client_id"]
        _v, ch = pkce()
        await st.full_login(cid, ch)  # asserts iss == BASE and state echoed


def test_http_issuer_refused():
    from tests.integration.test_oauth_support import builtin_config

    class Svc:
        def issuer(self) -> str: return "http://csb.example.com"
        def canonical_resource(self) -> str: return "http://csb.example.com/mcp"

    with pytest.raises(ConfigError):
        build_oauth_routes(Svc(), builtin_config())  # type: ignore[arg-type]
