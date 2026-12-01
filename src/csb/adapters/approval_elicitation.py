"""ApprovalChannel "elicitation": asks the connected MCP client (form mode) to approve/deny."""
from __future__ import annotations

import asyncio
import json
import shlex
from contextvars import ContextVar
from typing import Any

import mcp.types as mt

from csb.ports import ApprovalDecision, ApprovalRequest, Clock

# Set by the MCP tool wrapper for the duration of one tool call (ServerSession).
CURRENT_SESSION: ContextVar[Any | None] = ContextVar("csb_mcp_session", default=None)

# JSON-RPC id of that tool call: the elicitation is sent on the call's own response stream (not the standalone GET stream, which the
# client may not have opened yet: a lost elicitation = approval_expired).
CURRENT_REQUEST_ID: ContextVar[str | int | None] = ContextVar("csb_mcp_request_id", default=None)

SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "decision": {"type": "string", "enum": ["approve", "deny"], "title": "Decision"},
    },
    "required": ["decision"],
}


def short_code(request_hash: str) -> str:
    return request_hash[:8]


def render_message(req: ApprovalRequest) -> str:
    return (
        "csb approval required\n"
        f"alias: {req.alias}\n"
        + (f"reason: {req.reason}\n" if req.reason else "")
        + f"command: {shlex.join(req.argv)}\n"
        f"argv(json): {json.dumps(list(req.argv))}\n"
        f"approval id: {req.approval_id}\n"
        f"request id: {req.request_id}\n"
        f"code: {short_code(req.request_hash)}\n"
        f"expires: {req.expires_at.isoformat()}\n"
        f"Approve on the host: csb approve {req.approval_id}\n"
        "(answering here only acknowledges; a decline denies)"
    )


class ElicitationChannel:
    name = "elicitation"

    def __init__(self, clock: Clock) -> None:
        self._clock = clock
        self._tasks: dict[str, asyncio.Task[Any]] = {}

    def _decision(self, req: ApprovalRequest, verdict: Any, approver: str = "") -> ApprovalDecision:
        # request_hash always comes from OUR request, never from client-supplied data
        return ApprovalDecision(req.approval_id, req.request_hash, verdict, self.name, approver)

    async def request(self, req: ApprovalRequest) -> ApprovalDecision:
        session = CURRENT_SESSION.get()
        if session is None:
            return self._decision(req, "unavailable")
        try:
            supported = session.check_client_capability(
                mt.ClientCapabilities(elicitation=mt.ElicitationCapability()))
        except Exception:  # noqa: BLE001  # fail-closed: capability probe failure => unavailable
            supported = False
        if not supported:
            return self._decision(req, "unavailable")
        remaining = (req.expires_at - self._clock.now()).total_seconds()
        if remaining <= 0:
            return self._decision(req, "expired")
        rid = CURRENT_REQUEST_ID.get()
        kw: dict[str, Any] = {} if rid is None else {"related_request_id": rid}
        task = asyncio.ensure_future(session.elicit_form(render_message(req), SCHEMA, **kw))
        self._tasks[req.approval_id] = task
        try:
            done, _ = await asyncio.wait({task}, timeout=remaining)
            if not done:
                task.cancel()
                return self._decision(req, "expired")
            if task.cancelled():
                return self._decision(req, "expired")
            res = task.result()
        except asyncio.CancelledError:
            task.cancel()
            raise
        except Exception:  # noqa: BLE001  # fail-closed: elicitation error => unavailable
            return self._decision(req, "unavailable")
        finally:
            self._tasks.pop(req.approval_id, None)
        if res.action != "accept" or not isinstance(res.content, dict):
            return self._decision(req, "denied", "client")
        choice = res.content.get("decision")
        if choice == "approve":
            return self._decision(req, "granted", "client")
        # "deny" or anything unrecognised => deny (fail closed)
        return self._decision(req, "denied", "client")

    async def cancel(self, approval_id: str) -> None:
        task = self._tasks.pop(approval_id, None)
        if task is not None:
            task.cancel()
