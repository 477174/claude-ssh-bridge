"""csb doctor [--prod] [--strict] [--fix]."""
from __future__ import annotations

import json
import os
import shutil
from functools import partial
from typing import Annotated, Any

import typer

from csb.application.doctor import Check, DoctorEnv, run_doctor, summarize
from csb.cli.helpers import apply_artefacts, drift_list
from csb.cli.state import S, State
from csb.config.generators import connector, known_hosts
from csb.config.loader import check_config_perms, check_secret_perms, expand
from csb.config.schema import Config
from csb.errors import ConfigError, DoctorFailedError, InsecurePermissionsError


def _is_root() -> bool:
    return os.geteuid() == 0


def _perm_problems(st: State, cfg: Config) -> list[str]:
    out: list[str] = []
    for fn in (partial(check_config_perms, st.store.path()), partial(check_secret_perms, cfg)):
        try:
            fn()
        except (InsecurePermissionsError, OSError) as e:
            out.append(str(e))
    return out


def _hostkey_problems(cfg: Config) -> list[str]:
    out: list[str] = []
    for n, a in sorted(cfg.aliases.items()):
        try:
            known_hosts.from_alias(a)
        except ConfigError as e:
            out.append(f"{n}: {e}")
    return out


def build_env(st: State, app: Any, prod: bool) -> DoctorEnv:
    cfg = app.cfg
    return DoctorEnv(
        cfg=cfg, state=dict(st.store.read_state()), executor=app.ssh, tunnel=app.tunnel, audit=app.audit,
        service_status=app.service_admin().status, which=shutil.which,
        jwks_status=lambda: st.rt.jwks_status(cfg), jwt_selftest=lambda: st.rt.jwt_selftest(cfg),
        egress_ip=lambda alias: st.rt.egress_ip(app, alias), http_status=st.rt.http_status,
        perm_problems=lambda: _perm_problems(st, cfg), drift=lambda: drift_list(st, cfg),
        hostkey_problems=lambda: _hostkey_problems(cfg), path_exists=lambda p: expand(p).exists(),
        socket_present=lambda: st.rt.control_socket_path(st.store.state_dir()).exists(),
        oauth=st.rt.oauth_doctor(app), public_url=connector.url(cfg), running_as_root=_is_root(), prod=prod)


def _render(st: State, checks: list[Check], strict: bool) -> None:
    summ = summarize(checks, strict)
    data = {"checks": [c.as_dict() for c in checks], "summary": summ}
    text = "\n".join(f"[{c.status}] {c.name}: {c.detail}" for c in checks)
    text += f"\n{summ['pass']} pass, {summ['warn']} warn, {summ['fail']} fail"
    if summ["ok"]:
        st.out(data, text)
        return
    err = DoctorFailedError("doctor found problems")
    if st.json:
        typer.echo(json.dumps({"ok": False, "data": data, "error": {"code": err.code, "message": str(err)}}, sort_keys=True))
    else:
        typer.echo(text)
    raise typer.Exit(err.exit_code)


def register(app: typer.Typer) -> None:
    @app.command("doctor")
    def doctor(ctx: typer.Context, prod: Annotated[bool, typer.Option("--prod", help="read-only production smoke")] = False,
               strict: Annotated[bool, typer.Option("--strict", help="WARN counts as FAIL")] = False,
               fix: Annotated[bool, typer.Option("--fix", help="regenerate drifted artefacts (never with --prod)")] = False,
               ) -> None:
        st = S(ctx)
        if prod and fix:
            raise typer.BadParameter("--fix is not allowed with --prod (prod checks are read-only)")
        with st.guard():
            try:
                cfg = st.cfg()
                if fix:
                    apply_artefacts(st, cfg)
                app = st.app()
            except ConfigError as e:  # unloadable config is a doctor FAIL, not a crash
                _render(st, [Check("config.load", "FAIL", f"{e.code}: {e}")], strict)
                return
            _render(st, st.run(run_doctor(build_env(st, app, prod))), strict)
