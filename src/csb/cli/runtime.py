"""Seam between the CLI and the composition root (WP5). The CLI never imports adapters, subprocess or sockets.

`Runtime` bundles the few callables the CLI needs from `csb.composition`; tests inject a fake Runtime through
`CliRunner.invoke(app, ..., obj=runtime)`. `real_runtime()` imports composition lazily.
"""
from __future__ import annotations

import os
import pwd
import shutil
import sys
from collections.abc import Awaitable, Callable, Collection, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

from csb.config.schema import Config
from csb.ports import CloudflareApi, ConfigStore, ServiceUserManager, SshConfigResolver

Confirm = Callable[[str], Awaitable[bool]]
HTTP_TIMEOUT_S = 5.0


async def _no_unlock(app: Any, announce: Callable[[str], None]) -> bool:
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
    service_owner: Callable[[Config], tuple[int, int] | None] = field(default=lambda cfg: None)  # (uid, gid) of server.service_user
    unlock: Callable[[Any, Callable[[str], None]], Awaitable[bool]] = _no_unlock  # (app, announce(text)) -> prompted+unlocked (H14; adapters stay in composition)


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
        service_owner=c.service_owner, root_ops=c.root_ops, unlock=c.unlock_cli, ssh_resolver=c.build_ssh_resolver, service_users=c.build_service_user_manager, edit=_edit)


# ---- H11: root runs as the service user ----
DELEGATED_ENV = "CSB_DELEGATED"
ROOT_ONLY = {("service", "install"), ("service", "uninstall"), ("service", "harden"), ("doctor", None)}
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


def delegation_argv(user: str, uid: int, exe: list[str], argv: list[str],
                    which: Callable[[str], str | None] = shutil.which) -> list[str]:
    if which("setpriv"):
        return ["setpriv", f"--reuid={uid}", f"--regid={uid}", "--init-groups", "--inh-caps=-all",
                "--bounding-set=-all", "--no-new-privs", *exe, *argv]
    if which("runuser"):
        return ["runuser", "-u", user, "--", *exe, *argv]
    from csb.errors import ConfigError
    raise ConfigError("neither setpriv nor runuser found: cannot drop root to the service user")


def maybe_delegate(argv: list[str], service_user: str | None, *, euid: int | None = None,
                   environ: Mapping[str, str] | None = None, exe: list[str] | None = None,
                   which: Callable[[str], str | None] = shutil.which,
                   lookup: Callable[[str], Any] = pwd.getpwnam,
                   execve: Callable[[str, list[str], dict[str, str]], Any] = os.execvpe) -> bool:
    """Root + non-root service user + not a root-only command => exec self as the service user (never returns).
    Returns False when no delegation applies. Already delegated and still root => ConfigError (no loops)."""
    from csb.errors import ConfigError
    euid = os.geteuid() if euid is None else euid
    env = dict(os.environ if environ is None else environ)
    if euid != 0 or not service_user or service_user == "root" or is_root_only(argv):
        return False
    if env.get(DELEGATED_ENV):
        raise ConfigError("already delegated but still root: refusing to loop")
    try:
        pw = lookup(service_user)
    except KeyError:
        return False  # degraded: service user absent
    if pw.pw_uid == 0:
        return False
    cmd = delegation_argv(service_user, pw.pw_uid, exe or [sys.executable, "-m", "csb.cli.main"], argv, which)
    env.update({DELEGATED_ENV: "1", "HOME": pw.pw_dir, "USER": service_user, "LOGNAME": service_user})
    execve(cmd[0], cmd, env)
    return True
