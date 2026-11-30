"""Seam between the CLI and the composition root (WP5). The CLI never imports adapters, subprocess or sockets.

`Runtime` bundles the few callables the CLI needs from `csb.composition`; tests inject a fake Runtime through
`CliRunner.invoke(app, ..., obj=runtime)`. `real_runtime()` imports composition lazily.
"""
from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from csb.config.schema import Config
from csb.errors import CsbError
from csb.ports import CloudflareApi, ConfigStore

Confirm = Callable[[str], Awaitable[bool]]
HTTP_TIMEOUT_S = 5.0


@dataclass
class Runtime:
    store: Callable[[Path | None], ConfigStore]  # config store for --config (no config required to exist)
    build: Callable[..., Any]  # (config_path, confirm=None) -> composition.App
    run_op: Callable[[Any, str, dict[str, Any] | None], Awaitable[Any]]  # control socket, local fallback for on/off/panic/status
    control_socket_path: Callable[[Path], Path]  # state_dir -> socket path
    serve: Callable[[Path | None, bool], Awaitable[None]]  # (config_path, start_enabled)
    egress_ip: Callable[[Any, str], Awaitable[str | None]]  # (app, alias) -> current egress IP
    keygen: Callable[[Path], str]  # create bridge key, returns public line (init)
    validate_providers: Callable[[Config], None]  # provider-specific config hooks
    cf_api: Callable[[str, str | None, bool], CloudflareApi]  # (token, account_id, dry_run)
    http_status: Callable[[str], Awaitable[int]]
    jwks_status: Callable[[Config], Awaitable[str]]  # "ok" | failure text
    jwt_selftest: Callable[[Config], Awaitable[str]]  # raises on failure
    edit: Callable[[Path], None]


async def http_status(url: str) -> int:
    async with httpx.AsyncClient(timeout=HTTP_TIMEOUT_S, follow_redirects=False) as c:
        return (await c.get(url)).status_code


def jwks_url(cfg: Config) -> str:
    a = cfg.auth
    if a.provider == "cloudflare_access":
        return f"https://{a.team_domain}/cdn-cgi/access/certs"
    return a.jwks_url or ""


async def jwks_status(cfg: Config) -> str:
    url = jwks_url(cfg)
    if not url:
        return "no jwks url configured"
    try:
        code = await http_status(url)
    except httpx.HTTPError as e:
        return f"{url} unreachable: {type(e).__name__}"
    return "ok" if code == 200 else f"{url} returned HTTP {code}"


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

    def validate_providers(cfg: Config) -> None:
        hook = getattr(c, "validate_providers", None)
        if hook is not None:
            hook(cfg)
            return
        c.split_channels(cfg)  # unknown channel => ConfigError
        for reg, key, what in ((c.TUNNEL_PROVIDERS, cfg.tunnel.provider, "tunnel"), (c.AUTH_PROVIDERS, cfg.auth.provider, "auth")):
            if key not in reg:
                from csb.errors import ConfigError
                raise ConfigError(f"unknown {what} provider {key!r}")

    def cf_api(token: str, account: str | None, dry_run: bool) -> CloudflareApi:
        factory = getattr(c, "build_cf_api", None)
        if factory is None:
            raise CsbError("provider API client not available in this build (see docs/contract-requests/WP8.md)")
        return factory(token, account, dry_run=dry_run)  # type: ignore[no-any-return]

    async def egress(app: Any, alias: str) -> str | None:
        return await c.EgressIp(app.clock)(alias, app.cfg.aliases[alias])

    async def serve(path: Path | None, start_enabled: bool) -> None:
        await c.serve(path, start_enabled=start_enabled)

    return Runtime(
        store=store, build=c.build, run_op=c.run_op, control_socket_path=c.control_socket_path, serve=serve,
        egress_ip=egress, keygen=lambda p: c.FileKeyStore(expand(str(p))).generate(force=False),
        validate_providers=validate_providers, cf_api=cf_api, http_status=http_status, jwks_status=jwks_status,
        jwt_selftest=jwt_selftest, edit=_edit)
