"""csb connector instructions."""
from __future__ import annotations

import json
from typing import Annotated

import typer

from csb.cli.state import S
from csb.config.generators import connector
from csb.config.schema import CLAUDE_REDIRECT_URI

connector_app = typer.Typer(help="MCP client setup", no_args_is_help=True)
SERVER_KEY = "csb"  # connector name used in mcp__<connector>__ tool ids; user may rename (placeholder)


def ask_rules(name: str) -> dict[str, dict[str, list[str]]]:
    return {"permissions": {"ask": [f"mcp__{name}__ssh_exec", f"mcp__{name}__ssh_read"]}}


@connector_app.command("instructions")
def instructions(ctx: typer.Context,
                 client: Annotated[str, typer.Option("--client", help="claude|generic")] = "claude",
                 format_: Annotated[str, typer.Option("--format", help="text|json")] = "text",
                 name: Annotated[str, typer.Option("--name", help="connector name as shown in the client")] = SERVER_KEY,
                 ) -> None:
    st = S(ctx)
    with st.guard():
        if client not in ("claude", "generic"):
            raise typer.BadParameter("--client must be claude or generic")
        if format_ not in ("text", "json"):
            raise typer.BadParameter("--format must be text or json")
        cfg = st.cfg()
        data: dict[str, object] = {"client": client, "url": connector.url(cfg), "auth": cfg.auth.provider,
                                   "audience": cfg.auth.audience, "tools": list(connector.TOOLS)}
        if client == "claude":
            data["redirect_uri"] = CLAUDE_REDIRECT_URI
            data["settings"] = ask_rules(name)
        else:
            data["jwt_header"] = cfg.auth.jwt_header
        text = connector.render(cfg, client)  # type: ignore[arg-type]
        if client == "claude":  # replace the generated snippet by ask rules for the chosen connector name
            text = text[: text.index("3. Add to .claude/settings.json:")] + (
                "3. Add to .claude/settings.json:\n" + json.dumps(ask_rules(name), indent=2) + "\n")
        if st.json or format_ == "json":
            typer.echo(json.dumps({"ok": True, "data": data}, sort_keys=True) if st.json else json.dumps(data, indent=2))
        else:
            st.out(data, text)


def register(app: typer.Typer) -> None:
    app.add_typer(connector_app, name="connector")
