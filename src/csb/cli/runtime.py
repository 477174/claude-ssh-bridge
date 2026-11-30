"""Seam between the CLI and everything with side effects (adapters, subprocess, sockets).

Only `csb.composition` may import adapters, so the CLI talks to a `Services` object. The real one is built by
`csb.composition` (WP5, see docs/contract-requests/WP8.md); tests inject a fake via `CliRunner.invoke(app, ..., obj=fake)`.
"""
from __future__ import annotations

from collections.abc import Awaitable, Callable, Mapping
from pathlib import Path
from typing import Any, Protocol

from csb.config.schema import Config
from csb.ports import (AuditSink, CloudflareApi, ConfigStore, ProcessSupervisor, SshExecutor, TargetInstaller,
                       TunnelController)

SERVICE_NAME = "csb"
Confirm = Callable[[str], Awaitable[bool]]


class Services(Protocol):
    store: ConfigStore

    def executor(self, cfg: Config) -> SshExecutor: ...
    def installer(self, cfg: Config, confirm: Confirm) -> TargetInstaller: ...
    def audit(self, cfg: Config) -> AuditSink: ...
    def tunnel(self, cfg: Config) -> TunnelController: ...
    def cf_api(self, token: str, account_id: str | None, *, dry_run: bool) -> CloudflareApi: ...
    def supervisor(self, kind: str) -> ProcessSupervisor: ...
    def default_supervisor(self) -> str: ...  # systemd_user | launchd | foreground
    def exec_path(self) -> str: ...  # absolute path of the `csb` executable for the unit
    def control_socket_path(self) -> Path: ...
    async def control(self, op: str, args: Mapping[str, Any] | None = None) -> dict[str, Any] | None:
        """Reply `{ok, data|error}` from the daemon, or None when no daemon is listening (missing/refused socket)."""
        ...
    def validate_auth(self, cfg: Config) -> None: ...  # verifier `validate_config` hook; raises ConfigError
    async def ssh_effective(self, alias: str) -> Mapping[str, str]: ...  # `ssh -G`: hostname,user,port,proxyjump (lower-case keys)
    async def keygen(self, path: Path, *, force: bool) -> str: ...  # ed25519 0600, returns public key line
    async def egress_ip(self) -> str: ...
    async def http_status(self, url: str, timeout_s: float = 5.0) -> int: ...  # unauthenticated GET; raises on network error
    async def binary_version(self, binary: str) -> str | None: ...
    async def jwks_status(self, cfg: Config) -> str: ...  # "ok" or a failure description (reachability)
    async def jwt_selftest(self, cfg: Config) -> str: ...  # mint JWT with a locally generated key + JWKS; raises on failure
    async def ensure_service_user(self, name: str) -> str | None: ...  # None = unsupported/degraded mode
    async def edit_file(self, path: Path) -> None: ...  # run $EDITOR
    async def serve(self, cfg: Config, *, start_enabled: bool) -> None: ...  # foreground server


def build_services(config_path: Path | None) -> Services:
    """Real services: lazy import so the CLI is importable/testable without composition."""
    from csb.composition import build_services as _b  # type: ignore[import-not-found,unused-ignore]  # noqa: PLC0415
    return _b(config_path)  # type: ignore[no-any-return]
