"""Seam between the CLI and the composition root (WP5). The CLI never imports adapters, subprocess or sockets.

`Runtime` bundles the few callables the CLI needs from `csb.composition`; tests inject a fake Runtime through
`CliRunner.invoke(app, ..., obj=runtime)`. `real_runtime()` imports composition lazily.
"""
from __future__ import annotations

from collections.abc import Awaitable, Callable, Collection
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

from csb.config.schema import Config
from csb.ports import CloudflareApi, ConfigStore, ServiceUserManager, SshConfigResolver

Confirm = Callable[[str], Awaitable[bool]]
HTTP_TIMEOUT_S = 5.0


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
    service_owner: Callable[[Config], tuple[int, int] | None] = field(default=lambda cfg: None)  # (uid, gid) of server.service_user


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
    from csb.config.loader import expand
    from csb.config.store import TomlConfigStore

    def store(p: Path | None) -> ConfigStore:
        return TomlConfigStore(p or c.default_config_path())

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
        service_owner=c.service_owner, ssh_resolver=c.build_ssh_resolver, service_users=c.build_service_user_manager, edit=_edit)
