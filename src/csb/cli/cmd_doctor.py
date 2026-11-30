"""csb doctor [--prod] [--strict] [--fix]."""
from __future__ import annotations

import json
import os
from typing import Annotated

import typer

from csb.application.doctor import Check, DoctorEnv, run_doctor, summarize
from csb.cli.helpers import apply_artefacts, drift_list
from csb.cli.runtime import SERVICE_NAME
from csb.cli.state import S, State
from csb.config.generators import connector, known_hosts
from csb.config.loader import check_config_perms, check_secret_perms, expand
from csb.config.schema import Config
from csb.errors import ConfigError, DoctorFailedError, InsecurePermissionsError


def _is_root() -> bool:
    return os.geteuid() == 0


def _perm_problems(st: State, cfg: Config) -> list[str]:
    out: list[str] = []
    for fn in (lambda: check_config_perms(st.svc.store.path()), lambda: check_secret_perms(cfg)):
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


def build_env(st: State, cfg: Config, prod: bool) -> DoctorEnv:
    svc = st.svc
    return DoctorEnv(
        cfg=cfg, state=dict(svc.store.read_state()), executor=svc.executor(cfg), tunnel=svc.tunnel(cfg),
        audit=svc.audit(cfg), supervisor=svc.supervisor(svc.default_supervisor()), service_name=SERVICE_NAME,
        binary_version=svc.binary_version, jwks_status=lambda: svc.jwks_status(cfg),
        jwt_selftest=lambda: svc.jwt_selftest(cfg), egress_ip=svc.egress_ip, http_status=svc.http_status,
        perm_problems=lambda: _perm_problems(st, cfg), drift=lambda: drift_list(st, cfg),
        hostkey_problems=lambda: _hostkey_problems(cfg), path_exists=lambda p: expand(p).exists(),
        socket_present=lambda: svc.control_socket_path().exists(), public_url=connector.url(cfg),
        running_as_root=_is_root(), prod=prod)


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
            except ConfigError as e:  # unloadable config is a doctor FAIL, not a crash
                _render(st, [Check("config.load", "FAIL", f"{e.code}: {e}")], strict)
                return
            if fix:
                apply_artefacts(st, cfg)
            _render(st, st.run(run_doctor(build_env(st, cfg, prod))), strict)
