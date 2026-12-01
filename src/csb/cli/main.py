"""`csb` entry point (typer). Global options precede the subcommand: `csb --json --config X doctor --prod`."""
from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Annotated

import typer

from csb.cli import (
    cmd_alias,
    cmd_approval,
    cmd_auth,
    cmd_bridge,
    cmd_config,
    cmd_connector,
    cmd_doctor,
    cmd_init,
    cmd_key,
    cmd_secrets,
    cmd_service,
    cmd_sessions,
    cmd_setup,
    cmd_target,
    cmd_tunnel,
)
from csb.cli.runtime import maybe_delegate
from csb.cli.state import State
from csb.errors import CsbError

app = typer.Typer(name="csb", no_args_is_help=True, add_completion=False, pretty_exceptions_enable=False,
                  help="Safely let MCP clients run SSH via this machine's aliases.")


def _version(v: bool) -> None:
    if v:
        from importlib.metadata import PackageNotFoundError, version
        try:
            typer.echo(version("claude-ssh-bridge"))
        except PackageNotFoundError:
            typer.echo("0.0.0")
        raise typer.Exit(0)


def _delegate_if_root(config: Path | None) -> None:
    """H11: root re-execs as `server.service_user` (`csb` is the only entry point); root-only commands stay in-process."""
    from csb.config.loader import discover_config_path, parse_config
    try:
        user = parse_config(discover_config_path(config).read_text(encoding="utf-8")).server.service_user
    except (OSError, CsbError):
        return  # no/invalid config: run as-is, the command reports it
    maybe_delegate(sys.argv[1:], user)


@app.callback()
def _root(
    ctx: typer.Context,
    config: Annotated[Path | None, typer.Option("--config", help="config.toml path")] = None,
    json: Annotated[bool, typer.Option("--json", help="machine output {ok,data|error}")] = False,
    quiet: Annotated[bool, typer.Option("-q", "--quiet")] = False,
    verbose: Annotated[bool, typer.Option("-v", "--verbose")] = False,
    yes: Annotated[bool, typer.Option("--yes", help="assume yes where allowed (never panic clear)")] = False,
    version: Annotated[bool, typer.Option("--version", callback=_version, is_eager=True)] = False,
) -> None:
    injected = ctx.obj if ctx.obj is not None and not isinstance(ctx.obj, State) else None
    if injected is None and os.geteuid() == 0:
        _delegate_if_root(config)
    ctx.obj = State(config=config, json=json, quiet=quiet, verbose=verbose, yes=yes, injected=injected)


cmd_init.register(app)
cmd_config.register(app)
cmd_alias.register(app)
cmd_key.register(app)
cmd_secrets.register(app)
cmd_target.register(app)
cmd_tunnel.register(app)
cmd_bridge.register(app)
cmd_service.register(app)
cmd_approval.register(app)
cmd_setup.register(app)
cmd_auth.register(app)
cmd_sessions.register(app)
cmd_doctor.register(app)
cmd_connector.register(app)

if __name__ == "__main__":
    app()
