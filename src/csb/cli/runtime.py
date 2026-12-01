"""Seam between the CLI and the composition root (WP5). The CLI never imports adapters, subprocess or sockets.

`Runtime` bundles the few callables the CLI needs from `csb.composition`; tests inject a fake Runtime through
`CliRunner.invoke(app, ..., obj=runtime)`. `real_runtime()` imports composition lazily.
"""
from __future__ import annotations

import os
import pwd
import shutil
from collections.abc import Awaitable, Callable, Collection, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

from csb.config.schema import Config
from csb.ports import CloudflareApi, ConfigStore, ServiceUserManager, SshConfigResolver

Confirm = Callable[[str], Awaitable[bool]]
HTTP_TIMEOUT_S = 5.0


async def _no_unlock(app: Any, announce: Callable[[str], None], passphrase: str | None = None) -> bool:
    return False


@dataclass
class Runtime:
    store: Callable[[Path | None], ConfigStore]  # config store for --config (no config required to exist)
    build: Callable[..., Any]  # (config_path, confirm=None) -> composition.App
    run_op: Callable[[Any, str, dict[str, Any] | None], Awaitable[Any]]  # control socket, local fallback for on/off/panic/status
    control_socket_path: Callable[[Path], Path]  # state_dir -> socket path
    serve: Callable[[Path | None, bool, Collection[int] | None], Awaitable[None]]  # (config_path, start_enabled, allowed_uids; None = default {euid, 0})
    egress_ip: Callable[[Any, str], Awaitable[str | None]]  # (app, alias) -> current egress IP
    keygen: Callable[[Path], str]  # create bridge key, returns public line (init)
    validate_providers: Callable[[Config], None]  # provider-specific config hooks
    cf_api: Callable[[str, str | None, bool], CloudflareApi]  # (token, account_id, dry_run)
    http_status: Callable[[str], Awaitable[int]]
    jwks_status: Callable[[Config], Awaitable[str]]  # "ok" | failure text
    jwt_selftest: Callable[[Config], Awaitable[str]]  # raises on failure
    ssh_resolver: Callable[[str], SshConfigResolver]  # (ssh_bin) -> `ssh -G` resolver
    service_users: Callable[[Confirm], ServiceUserManager]  # (confirm(plan)) -> manager
    edit: Callable[[Path], None]
    # builtin OAuth seam (docs/OAUTH-RUNTIME-API.md); defaults keep non-builtin callers/fakes valid
    oauth_service: Callable[[Any], Any] = field(default=lambda app: app.oauth)  # (app) -> OAuthService (direct, in-process)
    oauth_doctor: Callable[[Any], Any] = field(default=lambda app: None)  # (app) -> doctor.OAuthProbe | None
    root_ops: Callable[[], Any] = field(default=lambda: None)  # () -> root_checks-like module (composition-provided; WP-E harden/doctor)
    service_home: Callable[[str], str] = field(default=lambda user: str(Path("~" + user).expanduser()))  # home dir of the service user
    root_doctor: Callable[[Config], Callable[[], Awaitable[Any]]] = field(default=lambda cfg: _no_root_checks)  # (cfg) -> async probe of the root-only doctor checks
    root_targets: Callable[[Path | None, Callable[[str], Awaitable[bool]]], Any] | None = None  # (config_path, confirm) -> TargetAdmin for the root CLI (D4)
    service_owner: Callable[[Config], tuple[int, int] | None] = field(default=lambda cfg: None)  # (uid, gid) of server.service_user
    unlock: Callable[..., Awaitable[bool]] = _no_unlock  # (app, announce(text)) -> prompted+unlocked (H14; adapters stay in composition)


async def _no_root_checks() -> list[tuple[str, str, str]]:
    return []


async def http_status(url: str) -> int:
    async with httpx.AsyncClient(timeout=HTTP_TIMEOUT_S, follow_redirects=False) as c:
        return (await c.get(url)).status_code


def jwks_url(cfg: Config) -> str:
    a = cfg.auth
    if a.provider == "cloudflare_access":
        return f"https://{a.team_domain}/cdn-cgi/access/certs"
    return a.jwks_url or ""


async def jwks_status(cfg: Config, validate: Callable[[Config], None], client: httpx.AsyncClient | None = None) -> str:
    """"ok" only if config is non-placeholder, JWKS has >=1 key and (cloudflare_access) get-identity is Access-shaped (JSON).
    NB: Cloudflare serves certs for ANY *.cloudflareaccess.com host (shared keys), so reachability alone proves nothing."""
    from csb.errors import ConfigError
    if cfg.auth.provider == "builtin":
        return "ok"  # no JWKS: opaque tokens checked against the OAuth store (doctor runs auth.builtin.* instead)
    try:
        validate(cfg)
    except ConfigError as e:
        return str(e)
    url = jwks_url(cfg)
    if not url:
        return "no jwks url configured"
    own = client or httpx.AsyncClient(timeout=HTTP_TIMEOUT_S, follow_redirects=False)
    try:
        async with own as c:
            r = await c.get(url)
            if r.status_code != 200:
                return f"{url} returned HTTP {r.status_code}"
            try:
                keys = r.json().get("keys")
            except (ValueError, AttributeError):
                keys = None
            if not keys:
                return f"{url} returned no signing keys"
            if cfg.auth.provider == "cloudflare_access":
                gi = f"https://{cfg.auth.team_domain}/cdn-cgi/access/get-identity"
                g = await c.get(gi)
                try:
                    shaped = isinstance(g.json(), dict) and g.status_code in (200, 400, 401, 403)
                except ValueError:
                    shaped = False
                if not shaped:
                    return f"{gi} not Access-shaped (HTTP {g.status_code})"
    except httpx.HTTPError as e:
        return f"{url} unreachable: {type(e).__name__}"
    return "ok"


def _selftest(inner: Callable[[Config], Awaitable[str]]) -> Callable[[Config], Awaitable[str]]:
    async def run(cfg: Config) -> str:
        return "n/a (builtin: opaque tokens)" if cfg.auth.provider == "builtin" else await inner(cfg)
    return run


def _edit(path: Path) -> None:
    import click
    click.edit(filename=str(path))


def real_runtime() -> Runtime:
    from csb import composition as c
    from csb.cli.selftest import jwt_selftest
    from csb.config.loader import discover_config_path, expand
    from csb.config.store import TomlConfigStore

    def store(p: Path | None) -> ConfigStore:
        return TomlConfigStore(p or discover_config_path())

    async def egress(app: Any, alias: str) -> str | None:
        res: str | None = await app.egress(alias, app.cfg.aliases[alias])
        return res

    async def serve(path: Path | None, start_enabled: bool, allowed_uids: Collection[int] | None) -> None:
        await c.serve(path, start_enabled=start_enabled, allowed_uids=allowed_uids)

    return Runtime(
        store=store, build=c.build, run_op=c.run_op, control_socket_path=c.control_socket_path, serve=serve,
        egress_ip=egress, keygen=lambda p: c.FileKeyStore(expand(str(p))).generate(force=False),
        validate_providers=c.validate_providers, cf_api=lambda token, account, dry_run: c.build_cf_api(token, account, dry_run=dry_run), http_status=http_status, jwks_status=lambda cfg: jwks_status(cfg, c.AUTH_VALIDATORS[cfg.auth.provider]),
        jwt_selftest=_selftest(jwt_selftest), oauth_service=lambda app: c.oauth_of(app), oauth_doctor=c.oauth_doctor_probe,
        service_owner=c.service_owner, root_ops=c.root_ops, root_targets=c.build_root_targets, root_doctor=lambda cfg: c.root_doctor_probe(cfg, Path()), unlock=c.unlock_cli, ssh_resolver=c.build_ssh_resolver, service_users=c.build_service_user_manager, edit=_edit)


# ---- H11: root runs as the service user ----
DELEGATED_ENV = "CSB_DELEGATED"
# in-process as root (target ...: the owner's own ssh via root + ticket keys from the unlocked daemon, D4): they touch root-owned things only (config, /etc, units) or merge root checks (doctor); every other command is
# delegated to the service user. `service install` does its root steps, then re-execs itself as the service user (force=True).
ROOT_ONLY = {("setup", None), ("service", "install"), ("service", "harden"), ("doctor", None), ("config", "set"), ("config", "edit"),
             ("target", "plan"), ("target", "install"), ("target", "uninstall"), ("target", "status"), ("target", "rotate-ticket-key"),
             ("target", "prune-backups")}
_VALUE_OPTS = {"--config"}


def command_path(argv: list[str]) -> tuple[str | None, str | None]:
    """First two positionals of a csb argv tail (global options skipped)."""
    pos: list[str] = []
    it = iter(argv)
    for a in it:
        if a in _VALUE_OPTS:
            next(it, None)
        elif not a.startswith("-"):
            pos.append(a)
        if len(pos) == 2:
            break
    return (pos[0] if pos else None, pos[1] if len(pos) > 1 else None)


def is_root_only(argv: list[str]) -> bool:
    c, sub = command_path(argv)
    return (c, sub) in ROOT_ONLY or (c, None) in ROOT_ONLY


def delegation_argv(user: str, uid: int, gid: int, exe: list[str], argv: list[str],
                    which: Callable[[str], str | None] = shutil.which) -> list[str]:
    if which("setpriv"):
        return ["setpriv", f"--reuid={uid}", f"--regid={gid}", "--init-groups", "--inh-caps=-all",
                "--bounding-set=-all", "--no-new-privs", *exe, *argv]
    if which("runuser"):
        return ["runuser", "-u", user, "--", *exe, *argv]
    from csb.errors import ConfigError
    raise ConfigError("neither setpriv nor runuser found: cannot drop root to the service user")


def service_exe() -> list[str]:
    """The csb the SERVICE USER can run (install metadata written by `csb service install`) - never root's own interpreter."""
    from csb.config.loader import read_install_exe
    from csb.errors import ConfigError
    exe = read_install_exe()
    if exe is None:
        raise ConfigError("no install metadata (/etc/csb/install.json): run `csb service install` as root to install csb for the service user")
    return [exe]


def delegation_plan(argv: list[str], service_user: str | None, *, euid: int | None = None,
                    environ: Mapping[str, str] | None = None, exe: list[str] | None = None,
                    which: Callable[[str], str | None] = shutil.which,
                    lookup: Callable[[str], Any] = pwd.getpwnam) -> tuple[list[str], dict[str, str], str] | None:
    """(command, env, cwd) to run `csb argv` as the service user, or None when delegation does not apply (not root, no/absent
    service user). Already delegated and still root => ConfigError (no loops)."""
    from csb.errors import ConfigError
    euid = os.geteuid() if euid is None else euid
    env = dict(os.environ if environ is None else environ)
    if euid != 0 or not service_user or service_user == "root":
        return None
    if env.get(DELEGATED_ENV):
        raise ConfigError("already delegated but still root: refusing to loop")
    try:
        pw = lookup(service_user)
    except KeyError:
        return None  # degraded: service user absent
    if pw.pw_uid == 0:
        return None
    cmd = delegation_argv(service_user, pw.pw_uid, pw.pw_gid, exe or service_exe(), argv, which)
    env.update({DELEGATED_ENV: "1", "HOME": pw.pw_dir, "USER": service_user, "LOGNAME": service_user})
    if os.path.isdir(f"/run/user/{pw.pw_uid}"):
        env["XDG_RUNTIME_DIR"] = f"/run/user/{pw.pw_uid}"  # user systemd (`csb service install`) needs it
    else:
        env.pop("XDG_RUNTIME_DIR", None)
    for k in ("XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME", "CSB_CONFIG", "DBUS_SESSION_BUS_ADDRESS", "XDG_SESSION_ID"):
        env.pop(k, None)  # root's locations must not leak into the service user's run
    return cmd, env, pw.pw_dir


def maybe_delegate(argv: list[str], service_user: str | None, *, euid: int | None = None,
                   environ: Mapping[str, str] | None = None, exe: list[str] | None = None,
                   which: Callable[[str], str | None] = shutil.which,
                   lookup: Callable[[str], Any] = pwd.getpwnam,
                   execve: Callable[[str, list[str], dict[str, str]], Any] = os.execvpe,
                   chdir: Callable[[str], Any] = os.chdir, force: bool = False) -> bool:
    """Root + non-root service user + not a root-only command => exec the service-user csb (never returns).
    Returns False when no delegation applies."""
    if is_root_only(argv) and not force:
        return False
    plan = delegation_plan(argv, service_user, euid=euid, environ=environ, exe=exe, which=which, lookup=lookup)
    if plan is None:
        return False
    cmd, env, cwd = plan
    chdir(cwd)  # root's cwd (e.g. /root, 0700) is unreadable by the service user
    execve(cmd[0], cmd, env)
    return True
