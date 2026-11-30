"""csb target authorized-key|plan|install|uninstall|status."""
from __future__ import annotations

from typing import Annotated, Literal

import typer

from csb.cli.helpers import read_pub
from csb.cli.state import S, State
from csb.config.generators import authorized_keys, gate
from csb.config.schema import Config
from csb.errors import ConfigError

target_app = typer.Typer(help="Install/inspect the restricted key + gate on a target", no_args_is_help=True)


def _alias(cfg: Config, name: str) -> None:
    if name not in cfg.aliases:
        raise ConfigError(f"unknown alias {name!r}")


def key_line(cfg: Config, name: str) -> str:
    a = cfg.aliases[name]
    return authorized_keys.render(read_pub(cfg), a.egress_cidrs, allow_any_source=a.allow_any_source)


def payload(cfg: Config, name: str, mode: Literal["readonly", "open"]) -> tuple[str, str, str]:
    a = cfg.aliases[name]
    conf = gate.render_conf(mode, cfg.policy.deny_patterns, (*cfg.policy.read_allowlist, *a.read_patterns))
    return gate.script(), key_line(cfg, name), conf


def _confirm_cb(st: State, assume_yes: bool):  # type: ignore[no-untyped-def]
    async def confirm(plan: str) -> bool:
        typer.echo(plan)
        return st.confirm("Apply this plan to the target?", assume_yes=assume_yes)
    return confirm


Via = Annotated[str | None, typer.Option("--via", help="existing ssh alias with admin access (default: the alias itself)")]
Mode = Annotated[str, typer.Option("--gate-mode", help="readonly|open")]


@target_app.command("authorized-key")
def authorized_key(ctx: typer.Context, alias: str) -> None:
    st = S(ctx)
    with st.guard():
        cfg = st.cfg()
        _alias(cfg, alias)
        line = key_line(cfg, alias)
        st.out({"alias": alias, "authorized_key": line}, line)


@target_app.command("plan")
def plan(ctx: typer.Context, alias: str, via: Via = None, gate_mode: Mode = "open") -> None:
    _plan(ctx, alias, via, gate_mode)


def _plan(ctx: typer.Context, alias: str, via: str | None, gate_mode: str) -> None:
    st = S(ctx)
    with st.guard():
        cfg = st.cfg()
        _alias(cfg, alias)
        mode = _mode(gate_mode)
        g, line, conf = payload(cfg, alias, mode)
        text = st.svc.installer(cfg, _confirm_cb(st, False)).plan(alias, g, line, conf, via_user_ssh=via or alias)
        st.out({"alias": alias, "plan": text}, text)


def _mode(m: str) -> Literal["readonly", "open"]:
    if m not in ("readonly", "open"):
        raise typer.BadParameter("--gate-mode must be readonly or open")
    return m  # type: ignore[return-value]


@target_app.command("install")
def install(ctx: typer.Context, alias: str, via: Via = None,
            create_user: Annotated[bool, typer.Option("--create-user")] = False,
            dry_run: Annotated[bool, typer.Option("--dry-run")] = False,
            yes: Annotated[bool, typer.Option("--yes")] = False, gate_mode: Mode = "open") -> None:
    st = S(ctx)
    with st.guard():
        cfg = st.cfg()
        _alias(cfg, alias)
        if create_user:
            raise ConfigError("--create-user is not supported by the installer yet (see docs/contract-requests/WP8.md)")
        g, line, conf = payload(cfg, alias, _mode(gate_mode))
        via_ssh = via or alias
        inst = st.svc.installer(cfg, _confirm_cb(st, yes or st.yes))
        text = inst.plan(alias, g, line, conf, via_user_ssh=via_ssh)
        if dry_run:
            st.out({"alias": alias, "dry_run": True, "plan": text}, text)
            return
        st.run(inst.install(alias, g, line, conf, via_user_ssh=via_ssh))  # confirm(plan) -> UserAbortError if declined
        st.out({"alias": alias, "installed": True}, f"installed on {alias}; verify: csb alias test {alias}")


@target_app.command("uninstall")
def uninstall(ctx: typer.Context, alias: str, via: Via = None,
              yes: Annotated[bool, typer.Option("--yes")] = False) -> None:
    st = S(ctx)
    with st.guard():
        cfg = st.cfg()
        _alias(cfg, alias)
        inst = st.svc.installer(cfg, _confirm_cb(st, yes or st.yes))
        st.run(inst.uninstall(alias, via_user_ssh=via or alias))
        st.out({"alias": alias, "installed": False}, f"uninstalled from {alias}")


@target_app.command("status")
def status(ctx: typer.Context, alias: str, via: Via = None) -> None:
    st = S(ctx)
    with st.guard():
        cfg = st.cfg()
        _alias(cfg, alias)
        res = dict(st.run(st.svc.installer(cfg, _confirm_cb(st, False)).status(alias, via_user_ssh=via or alias)))
        st.out({"alias": alias, **res}, "\n".join(f"{k}: {v}" for k, v in res.items()))


def register(app: typer.Typer) -> None:
    app.add_typer(target_app, name="target")
