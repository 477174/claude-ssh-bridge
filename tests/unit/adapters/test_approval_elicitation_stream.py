"""The elicitation must ride the tool call's own response stream (related_request_id), not the standalone GET stream."""
from datetime import UTC, datetime, timedelta

import mcp.types as mt

from csb.adapters.approval_elicitation import (
    CURRENT_REQUEST_ID,
    CURRENT_SESSION,
    ElicitationChannel,
)
from csb.ports import ApprovalRequest


class Session:
    def __init__(self) -> None:
        self.kw: dict = {}

    def check_client_capability(self, _cap) -> bool:
        return True

    async def elicit_form(self, message, schema, **kw):
        self.kw = kw
        return mt.ElicitResult(action="accept", content={"decision": "approve"})


class Clock:
    def now(self):
        return datetime.now(UTC)


async def test_related_request_id_passed():
    s = Session()
    r = ApprovalRequest("ap1", "ab" * 32, "req-1", "a", ("ls",), datetime.now(UTC) + timedelta(seconds=30))
    t1, t2 = CURRENT_SESSION.set(s), CURRENT_REQUEST_ID.set(7)
    try:
        assert (await ElicitationChannel(Clock()).request(r)).verdict == "granted"
    finally:
        CURRENT_REQUEST_ID.reset(t2)
        CURRENT_SESSION.reset(t1)
    assert s.kw == {"related_request_id": 7}
