"""Shared command helpers."""
from __future__ import annotations

from typing import Any

import typer

from csb.cli.state import State
from csb.config import drift
from csb.config.schema import Config
from csb.errors import ConfigError, CsbError

MIN_ID_PREFIX = 6


def ingress_enabled(state: Any) -> bool:
    return bool(state.get("enabled")) and not state.get("panic_locked") and not state.get("unreadable")


def apply_artefacts(st: State, cfg: Config, *, dry_run: bool = False) -> list[str]:
    """Regenerate ssh config / known_hosts / cloudflared.yml (the only writer; same call ConfigApply wraps)."""
    state = dict(st.store.read_state())
    return drift.apply(cfg, st.store.state_dir(), ingress_enabled=ingress_enabled(state), dry_run=dry_run)


def drift_list(st: State, cfg: Config) -> list[str]:
    state = dict(st.store.read_state())
    return drift.detect_drift(cfg, st.store.state_dir(), ingress_enabled=ingress_enabled(state))


def check_prefix(prefix: str) -> str:
    if len(prefix) < MIN_ID_PREFIX:
        raise ConfigError(f"approval id prefix must be at least {MIN_ID_PREFIX} characters")
    return prefix


def ensure_service_user(st: State, name: str, *, interactive: bool = True) -> str:
    """exists | created | degraded. Creation only after explicit confirmation (`--yes` or an interactive 'y');
    declined/unavailable => degraded same-user mode with a loud warning."""
    async def confirm(plan: str) -> bool:
        st.show_plan("Service user", plan)
        return st.yes or (interactive and st.confirm(f"Create service user {name!r}?"))

    mgr = st.rt.service_users(confirm)
    if mgr.exists(name):
        return "exists"
    try:
        st.run(mgr.create(name))
    except CsbError as e:
        try:
            hint = mgr.plan_create(name)
        except CsbError:
            hint = "unsupported on this platform"
        typer.echo(f"WARNING: service user {name!r} NOT created ({e}). Running in DEGRADED same-user mode: the state-dir secrets "
                "and config are readable by your own account, so a compromised bridge process is not isolated from you. "
                f"Create it later with `csb service install --create-user` (or: {hint}).", err=True)
        return "degraded"
    return "created"


def install_for_service_user(st: State, ops: Any) -> str:
    """Root step shared with `csb setup` (HostProvisioner.install_tree + write_pointers): csb under /opt/csb for the service user,
    then /etc/csb/{install.json,config-path}. Returns the service-user exe."""
    exe: str = st.run(ops.install_tool(ops.run_argv, ops.tool_spec()))
    ops.write_install_meta(exe)
    ops.write_pointer(st.store.path().resolve())
    return exe
