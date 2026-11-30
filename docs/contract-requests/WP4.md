# WP4 contract requests / deviations

1. STUDY §7 says "stateless". MCP elicitation is a server->client request and needs a
   stateful streamable-HTTP session (the client's answer arrives in a separate POST that a
   stateless server cannot route back). WP4 runs `stateless_http=False`. Auth is still verified on
   EVERY HTTP request (middleware), independent of the MCP session id. Request: amend §7 wording.
2. `ApprovalChannel.request(req)` carries no session. The elicitation channel finds the active MCP
   session through a ContextVar (`approval_elicitation.CURRENT_SESSION`) set by the tool wrapper. The
   use case MUST await `channel.request(...)` inside the tool-call task (or a task created from it,
   which copies contextvars). When the wait exceeds `mcp_wait_s`, the pending approval is
   completed by other channels / `ssh_poll`; elicitation then returns `expired`/cancelled.
3. `ToolFacade` (declared in `adapters/mcp_server.py`) gets the verified `AccessClaims` as `caller`.
