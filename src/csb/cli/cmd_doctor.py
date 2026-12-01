"""csb doctor [--prod] [--strict] [--fix]."""
from __future__ import annotations

import json
import os
import pwd
import shutil
import stat
from pathlib import Path
from typing import Annotated, Any

import typer

from csb.application.doctor import Check, DoctorEnv, Status, run_doctor, summarize
from csb.cli import ui
from csb.cli.helpers import apply_artefacts, drift_list
from csb.cli.state import S, State
from csb.config.generators import connector
from csb.config.loader import expand
from csb.config.schema import Config
from csb.errors import ConfigError, DoctorFailedError


def _is_root() -> bool:
    return os.geteuid() == 0


def _stat(p: Path) -> os.stat_result | None:
    try:
        return p.stat()
    except (FileNotFoundError, PermissionError):  # absent / not visible from this account: not a finding here
        return None


def _perm_problems(st: State, cfg: Config) -> list[str]:
    """Executor refuses a config that is not root-owned or is group/other-writable (file AND its directory): same rule here."""
    out: list[str] = []
    path = st.store.path()
    for p, what in ((path, "config"), (path.parent, "config dir")):
        s = _stat(p)
        if s is None:
            out.append(f"{what} {p} not readable")
        elif s.st_uid != 0:
            out.append(f"{what} {p} is not owned by root (uid {s.st_uid}): the executor refuses it")
        elif s.st_mode & 0o022:
            out.append(f"{what} {p} mode {oct(stat.S_IMODE(s.st_mode))} is group/other-writable")
    return out


def _state_path(st: State, name: str) -> Path:
    q = expand(name)
    return q if q.is_absolute() else st.store.state_dir() / q


def _secret_problems(st: State, cfg: Config) -> list[str]:
    """TOTP seed, oauth.db and tunnel credential: 0600 and owned by the service user (never root-owned copies in the state dir)."""
    try:
        svc_uid = pwd.getpwnam(cfg.server.service_user).pw_uid
    except KeyError:
        svc_uid = None
    out: list[str] = []
    names = [cfg.auth.builtin.totp_secret_file, cfg.auth.builtin.store_path] if cfg.auth.provider == "builtin" else []
    if cfg.tunnel.provider == "cloudflare":
        names.append(cfg.tunnel.credentials_file or "tunnel-credentials.json")
    for n in names:
        p = _state_path(st, n)
        s = _stat(p)
        if s is None:
            continue
        if s.st_mode & 0o077:
            out.append(f"{p} mode {oct(stat.S_IMODE(s.st_mode))} != 0600")
        if svc_uid is not None and s.st_uid != svc_uid:
            out.append(f"{p} is owned by uid {s.st_uid}, not the service user {cfg.server.service_user!r}")
    return out


def _executor_env_problems(cfg: Config) -> list[str]:
    out: list[str] = []
    if cfg.executor.owner:
        try:
            home = Path(pwd.getpwnam(cfg.executor.owner).pw_dir)
        except KeyError:
            return [f"executor.owner {cfg.executor.owner!r} does not exist"]
        try:
            if not (home / ".ssh").is_dir() and os.access(home, os.X_OK):
                out.append(f"{home}/.ssh missing: the owner has no ssh config/keys")
        except PermissionError:
            pass
    if cfg.executor.ssh_auth_sock:
        s = _stat(Path(cfg.executor.ssh_auth_sock))
        if s is None and os.access(Path(cfg.executor.ssh_auth_sock).parent, os.X_OK):
            out.append(f"executor.ssh_auth_sock {cfg.executor.ssh_auth_sock} is missing: start the owner's ssh-agent, then `sudo systemctl restart csb-executor`")
        elif s is not None and not stat.S_ISSOCK(s.st_mode):
            out.append(f"executor.ssh_auth_sock {cfg.executor.ssh_auth_sock} is not a socket")
    return out


def build_env(st: State, app: Any, prod: bool) -> DoctorEnv:
    cfg = app.cfg
    return DoctorEnv(
        cfg=cfg, state=dict(st.store.read_state()), executor=app.ssh, executor_control=app.executor, tunnel=app.tunnel, audit=app.audit,
        service_status=app.service_admin().status, which=shutil.which,
        jwks_status=lambda: st.rt.jwks_status(cfg), jwt_selftest=lambda: st.rt.jwt_selftest(cfg),
        http_status=st.rt.http_status,
        perm_problems=lambda: _perm_problems(st, cfg), drift=lambda: drift_list(st, cfg),
        secret_problems=lambda: _secret_problems(st, cfg), executor_env_problems=lambda: _executor_env_problems(cfg),
        path_exists=lambda p: _state_path(st, p).exists(),
        socket_present=lambda: st.rt.control_socket_path(st.store.state_dir()).exists(),
        oauth=st.rt.oauth_doctor(app), public_url=connector.url(cfg), running_as_root=_is_root(), prod=prod,
        extra=tuple(app.doctor_extra), now=app.clock.now)


def _render(st: State, checks: list[Check], strict: bool) -> None:
    summ = summarize(checks, strict)
    data = {"checks": [c.as_dict() for c in checks], "summary": summ}
    if summ["ok"]:
        st.out(data, kind="doctor")
        return
    err = DoctorFailedError("doctor found problems")
    if st.json:
        typer.echo(json.dumps({"ok": False, "data": data, "error": {"code": err.code, "message": str(err)}}, sort_keys=True))
    else:
        ui.RENDERERS["doctor"](st.view(), data, st.now())
    raise typer.Exit(err.exit_code)


_ROOT_STATUS: dict[str, Status] = {"ok": "PASS", "warn": "WARN", "fail": "FAIL"}


def _root_doctor(st: State, prod: bool, fix: bool) -> list[Check] | None:
    """Root: run the service-user checks DELEGATED (as the service user, state under ITS home) and merge the root-only checks
    (mnt_writable, unit hardening, exposure). Nothing is built or created as root. None => no delegation applies (degraded)."""
    from csb.cli.runtime import delegation_plan
    cfg = st.cfg()
    argv = [*(["--config", str(st.config)] if st.config else []), "--json", "doctor", *(["--prod"] if prod else []), *(["--fix"] if fix else [])]
    plan = delegation_plan(argv, cfg.server.service_user)
    ops = st.rt.root_ops()
    if plan is None or ops is None:
        return None
    cmd, env, cwd = plan
    os.chdir(cwd)  # root's cwd may be unreadable by the service user
    _rc, out, err = st.run(ops.run_argv(cmd, 180.0, env))
    try:
        data = json.loads(next(ln for ln in reversed(out.splitlines()) if ln.startswith("{")))["data"]
        checks = [Check(c["name"], c["status"] if c["status"] in ("PASS", "WARN") else "FAIL", c["detail"]) for c in data["checks"]]
    except (StopIteration, ValueError, KeyError, TypeError):
        return [Check("doctor.delegated", "FAIL", f"service-user doctor gave no result: {(err or out).strip()[-300:]}")]
    mine = {n: Check(n, _ROOT_STATUS.get(s, "FAIL"), d) for n, s, d in st.run(st.rt.root_doctor(cfg)())}
    return [mine.pop(c.name, c) for c in checks] + list(mine.values())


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
                if _is_root() and st.injected is None:
                    merged = _root_doctor(st, prod, fix)
                    if merged is not None:
                        _render(st, merged, strict)
                        return
                cfg = st.cfg()
                if fix:
                    apply_artefacts(st, cfg)
                app = st.app()
            except ConfigError as e:  # unloadable config is a doctor FAIL, not a crash
                _render(st, [Check("config.load", "FAIL", f"{e.code}: {e}")], strict)
                return
            _render(st, st.run(run_doctor(build_env(st, app, prod))), strict)
