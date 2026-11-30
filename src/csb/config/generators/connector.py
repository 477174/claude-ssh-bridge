"""Client connector instructions + Claude settings snippet."""
from __future__ import annotations

import json
from typing import Literal

from csb.config.schema import CLAUDE_REDIRECT_URI, Config

TOOLS = ("ssh_list_aliases", "ssh_read", "ssh_exec", "ssh_poll", "bridge_status")


def url(cfg: Config) -> str:
    return f"https://{cfg.tunnel.hostname}{cfg.server.path}"


def settings_snippet() -> str:
    return json.dumps({"permissions": {
        "ask": ["mcp__csb__ssh_exec"],
        "allow": ["mcp__csb__ssh_read", "mcp__csb__ssh_list_aliases"]}}, indent=2)


def render(cfg: Config, client: Literal["claude", "generic"] = "generic") -> str:
    lines = [f"MCP URL: {url(cfg)}", f"Auth provider: {cfg.auth.provider} (audience {cfg.auth.audience})",
             "Tools: " + ", ".join(TOOLS)]
    if client == "claude":
        lines += ["1. Add a custom connector with the URL above in the client connectors page.",
                  f"2. OAuth redirect URI to allow: {CLAUDE_REDIRECT_URI}",
                  "3. Add to .claude/settings.json:", settings_snippet()]
    else:
        lines.append(f"Send a valid token in header {cfg.auth.jwt_header} or Authorization: Bearer.")
    return "\n".join(lines) + "\n"
