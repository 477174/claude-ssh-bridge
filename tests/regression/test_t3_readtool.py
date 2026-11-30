"""T3 (adapter slice): ssh_read can never be upgraded/silently routed as exec; the adapter forwards the
tool name verbatim and surfaces PolicyDeniedError from the facade as a tool error."""
import pytest
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

from csb.errors import PolicyDeniedError
from tests.integration.test_mcp_support import FakeFacade, Keys, mcp_stack


class StrictFacade(FakeFacade):
    async def execute(self, *, tool, alias, argv, reason, caller):
        self.calls.append((tool, argv))
        if tool == "ssh_read" and argv[0] != "ls":
            raise PolicyDeniedError("not a read command")
        return {"status": "ok"}


@pytest.mark.integration
async def test_t3_readtool_nonread_rejected():
    k = Keys()
    f = StrictFacade()
    async with mcp_stack(k, f) as (url, _f, _s):
        async with streamablehttp_client(url, headers={"Authorization": f"Bearer {k.mint()}"}) as (r, w, _g):
            async with ClientSession(r, w) as s:
                await s.initialize()
                res = await s.call_tool("ssh_read", {"alias": "web-1", "argv": ["rm", "-rf", "x"]})
                assert res.isError and "policy_denied" in str(res.content)
                assert f.calls[-1][0] == "ssh_read"  # never re-labelled as ssh_exec
                tools = {t.name for t in (await s.list_tools()).tools}
                assert not tools & {"ssh", "shell", "run", "exec"}  # no generic shell tool
