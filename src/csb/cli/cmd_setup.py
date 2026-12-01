"""`csb setup`: guided wizard. Flags -> SetupOptions; orchestration lives in application/setup.py (SetupRunner)."""
from __future__ import annotations

import asyncio
import os
import stat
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


def _root_dir(p: Path) -> bool:
    """Every component from `/` to the file is root-owned and not group/other-writable (what the executor demands)."""
    from csb.domain.exec_wire import chain_perms_ok
    try:
        parts = [Path("/"), *[Path("/", *p.parts[1:i + 1]) for i in range(1, len(p.parts))]]
        return chain_perms_ok([(s.st_uid, s.st_mode, stat.S_ISLNK(s.st_mode)) for s in map(os.lstat, parts)], trusted_uid=0)
    except OSError:
        return False


def _default_config() -> Path:
    """--config > $CSB_CONFIG > the root-owned pointer /etc/csb/config-path (an existing install) > /etc/csb/config.toml (fresh host).
    A pointer target whose directory is not root-owned (old install under the service user's home) is replaced by /etc/csb/config.toml:
    the executor refuses a config the service user could rewrite."""
    if os.environ.get("CSB_CONFIG"):
        return Path(os.environ["CSB_CONFIG"])
    try:
        ptr = read_config_pointer()
    except CsbError:
        ptr = None
    return ptr if ptr is not None and _root_dir(ptr) else Path(DEFAULT_CONFIG)


def build_options(**kw: Any) -> SetupOptions:
    return SetupOptions(assume_yes=kw["yes"], check_only=kw["check"], reconfigure=tuple(kw["reconfigure"] or ()),
                        aliases=_csv(kw["aliases"]), hostname=kw["hostname"], tunnel_name=kw["tunnel_name"],
                        service_user=kw["service_user"], allow_wsl_automount=kw["allow_wsl_automount"],
                        first_grant_timeout_s=kw["first_grant_timeout"], owner=kw.get("owner"), migrate_only=kw.get("migrate_only", False))


async def _drive(st: Any, opts: SetupOptions, prompter: Any, config_path: Path, u: ui.Ui, runner: Any, answers: dict[str, Any] | None = None) -> int:
    """Uses the SetupRunner (WP-A): `plan(ctx)` -> [(step, StepState)], `run(ctx)` -> [(step, changed)] (stops at the first failure)."""
    ctx = SetupContext(opts, config_path, dict(answers or {}))
    plan = await runner.plan(ctx)
    rows = [(s.id, s.title, state) for s, state in plan]
    rs.render_checklist(u, rows)
    if opts.check_only:
        return 0 if all(r[2].status == "done" for r in rows) else 1
    results = await runner.run(ctx)
    titles = {s.id: s.title for s, _ in plan}
    def _id(r: Any) -> str:
        s = getattr(r, "step", r[0] if isinstance(r, tuple) else "")
        return str(getattr(s, "id", s))

    rs.render_summary(u, [(titles.get(_id(r), _id(r)), bool(getattr(r, "changed", r[1] if isinstance(r, tuple) else False))) for r in results],
                      ctx.answers.get("connector_url"))
    return 0


def run_setup(st: Any, opts: SetupOptions, *, euid: int | None = None, interactive: bool | None = None, prompter: Any = None,
              runner: Any = None, dry_run: bool = False) -> int:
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
        return asyncio.run(_drive(st, opts, prompter, cfg_path, u, runner, {"dry_run": True} if dry_run else None))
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
              yes: Annotated[bool, typer.Option("--yes", help="accept plans (never the WSL automount change)")] = False,
              aliases: Annotated[str | None, typer.Option("--aliases", help="a,b: ssh aliases to expose")] = None,
              hostname: Annotated[str | None, typer.Option("--hostname")] = None,
              tunnel_name: Annotated[str | None, typer.Option("--tunnel-name")] = None,
              service_user: Annotated[str, typer.Option("--service-user")] = "csb",
              owner: Annotated[str | None, typer.Option("--owner", help="account whose ~/.ssh the executor uses (default: SUDO_USER, else root)")] = None,
              migrate_only: Annotated[bool, typer.Option("--migrate-only", help="only clean up an old (gate/vault) install")] = False,
              allow_wsl_automount: Annotated[bool, typer.Option("--allow-wsl-automount")] = False,
              first_grant_timeout: Annotated[int, typer.Option("--first-grant-timeout", min=0, help="seconds to wait for the first Claude connection (0 = do not wait)")] = 600) -> None:
        """Guided setup (run with sudo; re-runnable; --check to inspect). Asks only: which aliases + the TOTP code."""
        st = S(ctx)
        opts = build_options(yes=yes or st.yes, check=check, reconfigure=reconfigure, aliases=aliases, hostname=hostname,
                             tunnel_name=tunnel_name, service_user=service_user, allow_wsl_automount=allow_wsl_automount,
                             first_grant_timeout=first_grant_timeout, owner=owner, migrate_only=migrate_only)
        raise typer.Exit(run_setup(st, opts))

    @app.command("migrate")
    def migrate(ctx: typer.Context,
                dry_run: Annotated[bool, typer.Option("--dry-run", help="print what would be done; change nothing")] = False,
                yes: Annotated[bool, typer.Option("--yes")] = False,
                owner: Annotated[str | None, typer.Option("--owner")] = None,
                service_user: Annotated[str, typer.Option("--service-user")] = "csb") -> None:
        """Clean up an old (gate/vault) install: targets keep every non-csb line (= `setup --migrate-only`)."""
        st = S(ctx)
        opts = build_options(yes=yes or st.yes, check=False, reconfigure=None, aliases=None, hostname=None, tunnel_name=None,
                             service_user=service_user, allow_wsl_automount=False, first_grant_timeout=0, owner=owner, migrate_only=True)
        raise typer.Exit(run_setup(st, opts, dry_run=dry_run))


__all__ = ["build_options", "register", "run_setup"]
