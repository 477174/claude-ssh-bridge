"""O11: tokens are bound to the canonical resource (RFC 8707)."""
from __future__ import annotations

import pytest

from tests.integration.test_oauth_support import BASE, MCP_URL, oauth_stack, pkce

pytestmark = pytest.mark.integration


async def test_foreign_resource_rejected_at_authorize():
    async with oauth_stack() as st:
        cid = (await st.register()).json()["client_id"]
        _, ch = pkce()
        for res in ("https://evil.example/mcp", "https://csb.example.com/other", f"{MCP_URL}/"):
            r = await st.authorize(cid, challenge=ch, resource=res)
            assert "/login" not in r.headers.get("location", ""), res


async def test_canonical_or_absent_resource_accepted():
    async with oauth_stack() as st:
        cid = (await st.register()).json()["client_id"]
        _, ch = pkce()
        assert (await st.authorize(cid, challenge=ch, resource=MCP_URL)).status_code == 302
        assert (await st.authorize(cid, challenge=ch)).status_code == 302


async def test_token_for_other_audience_not_accepted_by_verifier():
    from datetime import UTC, datetime

    from csb.adapters.builtin_verifier import BuiltinAccessVerifier
    from csb.errors import InvalidTokenError
    from csb.ports import AccessClaims

    class Svc:
        def canonical_resource(self) -> str: return MCP_URL

        async def verify_access(self, token: str) -> AccessClaims:
            return AccessClaims("owner", "owner", ("https://other.example/mcp",), BASE, datetime(2030, 1, 1, tzinfo=UTC))

    with pytest.raises(InvalidTokenError):
        await BuiltinAccessVerifier(Svc()).verify("t")  # type: ignore[arg-type]
