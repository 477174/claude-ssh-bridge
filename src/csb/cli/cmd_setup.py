"""`csb setup`: guided wizard. Flags -> SetupOptions; orchestration lives in application/setup.py (SetupRunner)."""
from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path
from typing import Annotated, Any

import typer

from csb.cli import ui
from csb.cli.setup_prompter import NonInteractivePrompter, TtyPrompter, is_tty
from csb.cli.state import S
from csb.cli.ui import render_setup as rs
from csb.config.loader import read_config_pointer
from csb.errors import CsbError
from csb.ports import SetupContext, SetupOptions

SUDO_CMD = "sudo csb setup"
DEFAULT_CONFIG = "/etc/csb/config.toml"


def _csv(v: str | None) -> tuple[str, ...] | None:
    return None if v is None else tuple(x.strip() for x in v.split(",") if x.strip())


def _sudo_cmd(argv: list[str]) -> str:
    return " ".join(["sudo", "csb", "setup", *argv[argv.index("setup") + 1:]]) if "setup" in argv else SUDO_CMD


def _default_config() -> Path:
    """--config > $CSB_CONFIG > the root-owned pointer /etc/csb/config-path (an existing install) > /etc/csb/config.toml (fresh host)."""
    if os.environ.get("CSB_CONFIG"):
        return Path(os.environ["CSB_CONFIG"])
    try:
        return read_config_pointer() or Path(DEFAULT_CONFIG)
    except CsbError:
        return Path(DEFAULT_CONFIG)


def build_options(**kw: Any) -> SetupOptions:
    return SetupOptions(assume_yes=kw["yes"], check_only=kw["check"], reconfigure=tuple(kw["reconfigure"] or ()),
                        aliases=_csv(kw["aliases"]), hostname=kw["hostname"], tunnel_name=kw["tunnel_name"],
                        service_user=kw["service_user"], allow_wsl_automount=kw["allow_wsl_automount"],
                        consent_timeout_s=kw["consent_timeout"], skip_consent=kw["skip_consent"])


async def _drive(st: Any, opts: SetupOptions, prompter: Any, config_path: Path, u: ui.Ui, runner: Any) -> int:
    """Uses the SetupRunner (WP-A): `plan(ctx)` -> [(step, StepState)], `run(ctx)` -> [(step, changed)] (stops at the first failure)."""
    ctx = SetupContext(opts, config_path, {})
    plan = await runner.plan(ctx)
    rows = [(s.id, s.title, state) for s, state in plan]
    rs.render_checklist(u, rows)
    if opts.check_only:
        return 0 if all(r[2].status == "done" for r in rows) else 1
    results = await runner.run(ctx)
    titles = {s.id: s.title for s, _ in plan}
    rs.render_summary(u, [(titles.get(getattr(r, "step", r[0] if isinstance(r, tuple) else ""), "step"),
                           bool(getattr(r, "changed", r[1] if isinstance(r, tuple) else False))) for r in results],
                      ctx.answers.get("connector_url"))
    return 0


def run_setup(st: Any, opts: SetupOptions, *, euid: int | None = None, interactive: bool | None = None, prompter: Any = None,
              runner: Any = None) -> int:
    u = st.view(err=True)
    if (os.geteuid() if euid is None else euid) != 0:
        rs.render_not_root(u, _sudo_cmd(sys.argv))
        return 1
    tty = is_tty() if interactive is None else interactive
    prompter = prompter or (TtyPrompter(u, opts=opts) if tty else NonInteractivePrompter(opts))
    cfg_path = st.config or _default_config()
    if runner is None:
        from csb.composition import build_setup
        runner = build_setup(opts, prompter, cfg_path, on_event=lambda ev: rs.event_line(u, ev))
    try:
        return asyncio.run(_drive(st, opts, prompter, cfg_path, u, runner))
    except CsbError as e:
        step = str(getattr(e, "details", {}).get("step", "?")) if isinstance(getattr(e, "details", None), dict) else "?"
        hint = getattr(e, "details", {}).get("fix_hint") if isinstance(getattr(e, "details", None), dict) else None
        rs.render_setup_failure(u, step, e.code, str(e), hint)
        return int(e.exit_code)
    except (KeyboardInterrupt, EOFError):
        rs.render_setup_failure(u, "-", "aborted", "interrupted; re-run `sudo csb setup` to resume", None)
        return 130


def register(app: typer.Typer) -> None:
    @app.command("setup")
    def setup(ctx: typer.Context,
              check: Annotated[bool, typer.Option("--check", help="detect only; exit 0 if all done else 1")] = False,
              reconfigure: Annotated[list[str] | None, typer.Option("--reconfigure", help="STEP to force re-run (repeat)")] = None,
              yes: Annotated[bool, typer.Option("--yes", help="accept install plans (never consent/host-key/WSL automount)")] = False,
              aliases: Annotated[str | None, typer.Option("--aliases", help="a,b: aliases to expose")] = None,
              hostname: Annotated[str | None, typer.Option("--hostname")] = None,
              tunnel_name: Annotated[str | None, typer.Option("--tunnel-name")] = None,
              service_user: Annotated[str, typer.Option("--service-user")] = "csb",
              allow_wsl_automount: Annotated[bool, typer.Option("--allow-wsl-automount")] = False,
              skip_consent: Annotated[bool, typer.Option("--skip-consent")] = False,
              consent_timeout: Annotated[int, typer.Option("--consent-timeout", min=1, help="seconds")] = 300) -> None:
        """Guided setup (run with sudo; re-runnable; --check to inspect)."""
        st = S(ctx)
        opts = build_options(yes=yes or st.yes, check=check, reconfigure=reconfigure, aliases=aliases, hostname=hostname,
                             tunnel_name=tunnel_name, service_user=service_user, allow_wsl_automount=allow_wsl_automount,
                             skip_consent=skip_consent, consent_timeout=consent_timeout)
        raise typer.Exit(run_setup(st, opts))


__all__ = ["build_options", "register", "run_setup"]
