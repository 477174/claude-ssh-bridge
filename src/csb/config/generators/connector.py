"""Client connector instructions: the exact Claude steps printed by the wizard and `csb connector instructions`."""
from __future__ import annotations

import json

from csb.config.schema import CLAUDE_REDIRECT_URI, Config

TOOLS = ("ssh_list_aliases", "ssh_read", "ssh_exec", "ssh_poll", "bridge_status")


def url(cfg: Config) -> str:
    return f"https://{cfg.tunnel.hostname}{cfg.server.path}"


def settings_snippet() -> str:
    return json.dumps({"permissions": {
        "ask": ["mcp__csb__ssh_exec"],
        "allow": ["mcp__csb__ssh_read", "mcp__csb__ssh_list_aliases"]}}, indent=2)


def claude_steps(mcp_url: str) -> tuple[str, ...]:
    """Verbatim instructions (docs/STUDY-SIMPLE.md §5)."""
    return (
        "Individual plans: claude.ai/customize/connectors (Claude Desktop: Customize > Connectors) > + Add > Add custom connector.",
        "  Name: any",
        f"  URL: {mcp_url}",
        "  Authentication: Sign in now",
        "  OAuth client: Use Claude's published identity (Recommended)",
        "  Click Connect, then enter the 6-digit code from your authenticator.",
        "Team/Enterprise: the Owner adds it at claude.ai/admin-settings/connectors > Add > Custom > Web; members then click Connect.",
        "Cloud sessions: enable the connector for the session.",
    )


def render(cfg: Config, client: str = "generic") -> str:
    lines = [f"MCP URL: {url(cfg)}", f"Auth provider: {cfg.auth.provider}", "Tools: " + ", ".join(TOOLS)]
    if client == "claude":
        lines += [*claude_steps(url(cfg)), f"OAuth redirect URI to allow: {CLAUDE_REDIRECT_URI}"]
    else:
        lines.append("Send a valid OAuth access token as Authorization: Bearer.")
    return "\n".join(lines) + "\n"
