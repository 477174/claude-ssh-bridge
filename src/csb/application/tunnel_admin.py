"""Tunnel admin (setup/status) and service admin (install/uninstall/status through a ProcessSupervisor)."""
from __future__ import annotations

import base64
import json
import os
import secrets
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from csb.config.schema import Config
from csb.errors import BridgeLockedError, ConfigError, CsbError, TunnelError, UserAbortError
from csb.ports import (
    AuditSink,
    Clock,
    ConfigStore,
    ProcessStatus,
    ProcessSupervisor,
    SecretVault,
    TunnelController,
    TunnelStatus,
)


class TunnelAdmin:
    def __init__(self, *, cfg: Config, tunnel: TunnelController) -> None:
        self._cfg, self._tunnel = cfg, tunnel

    async def setup(self) -> None:
        t = self._cfg.tunnel
        await self._tunnel.setup(t.name or "", t.hostname, self._cfg.server.port)

    async def status(self) -> TunnelStatus:
        return await self._tunnel.status()


class ServiceAdmin:
    def __init__(self, *, supervisor: ProcessSupervisor, name: str, unit_text: Callable[[], str]) -> None:
        self._sup, self._name, self._unit = supervisor, name, unit_text

    async def install(self, *, start: bool = True) -> Path:
        path = self._sup.install(self._name, self._unit())
        reload_: Callable[[], Awaitable[None]] | None = getattr(self._sup, "reload", None)
        if reload_ is not None:  # systemd_user: daemon-reload before start (Amendment 1 r)
            await reload_()
        if start:
            await self._sup.start(self._name)
        return path

    async def uninstall(self) -> None:
        await self._sup.stop(self._name)
        self._sup.uninstall(self._name)

    async def status(self) -> ProcessStatus:
        return await self._sup.status(self._name)

    async def start(self) -> None:
        await self._sup.start(self._name)

    async def stop(self) -> None:
        await self._sup.stop(self._name)


MANUAL_STEPS = (
    "No API token (tunnel.api_token_file) and no cert.pem found. Manual rotation: "
    "`cloudflared tunnel login`, then `csb tunnel rotate-credential --method cert`, or create an API token "
    "with scope Account > Cloudflare Tunnel > Edit, save it 0600 and set tunnel.api_token_file."
)


class TunnelApi(Protocol):
    """Subset of the concrete Cloudflare API client used for rotation (adapters/cf_api.CloudflareApiClient)."""
    async def find_tunnel(self, name: str) -> tuple[str, str]: ...  # (account_id, tunnel_id)
    async def rotate_tunnel_secret(self, tunnel_id: str, secret_b64: str) -> None: ...
    async def cut_connections(self, tunnel_id: str) -> None: ...


class CertOps(Protocol):
    """cert.pem operations (adapters/cloudflared.CloudflaredController)."""
    async def create_with_cert(self, name: str, cert: Path) -> tuple[str, bytes]: ...  # (tunnel_id, credential JSON)
    async def route_dns_overwrite(self, name: str, hostname: str, cert: Path) -> None: ...
    async def delete_tunnel(self, name: str, cert: Path) -> None: ...


@dataclass(frozen=True, slots=True)
class RotationReport:
    method: str
    tunnel: str
    restarted: bool
    config_set: str | None  # exact `csb config set` line when the config could not be written


class TunnelRotator:
    """`csb tunnel rotate-credential`: new connector secret via API (preferred) or cert.pem; clears the panic flag.

    The new credential goes to the vault (H14) when one is wired, else to `credentials_file` (0600, atomic).
    Secrets are never logged/audited/returned."""

    def __init__(self, *, cfg: Config, store: ConfigStore, audit: AuditSink, clock: Clock,
                 tunnel: TunnelController, cert_ops: CertOps | None = None, vault: SecretVault | None = None,
                 credentials_file: Path | None = None) -> None:
        self._cfg, self._store, self._audit, self._clock = cfg, store, audit, clock
        self._tunnel, self._cert_ops, self._vault, self._path = tunnel, cert_ops, vault, credentials_file

    def choose(self, method: str, *, api: TunnelApi | None, cert: Path | None) -> str:
        if method not in ("api", "cert", "auto"):
            raise ConfigError("--method must be api|cert|auto")
        if method == "api" and api is None:
            raise ConfigError("API method needs tunnel.api_token_file (scope: Cloudflare Tunnel: Edit)")
        if method == "cert" and (cert is None or not cert.is_file()):
            raise ConfigError("cert method needs a readable cert.pem (--cert)")
        if method != "auto":
            return method
        if api is not None:
            return "api"
        if cert is not None and cert.is_file():
            return "cert"
        raise TunnelError(MANUAL_STEPS)

    def _preflight(self) -> None:
        if self._vault is not None:
            if not self._vault.unlocked:
                raise BridgeLockedError("unlock first (`csb on`), the new credential is stored in the vault")
        elif self._path is None:
            raise ConfigError("tunnel.credentials_file not set")
        else:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            if not os.access(self._path.parent, os.W_OK):
                raise ConfigError(f"cannot write {self._path}")

    def _store_credential(self, data: bytes) -> None:
        if self._vault is not None:
            self._vault.put("tunnel_credential", data)
            return
        assert self._path is not None
        tmp = self._path.with_name(self._path.name + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, self._path)

    async def rotate(self, *, method: str = "auto", api: TunnelApi | None = None, cert: Path | None = None,
                     confirm: Callable[[str], bool]) -> RotationReport:
        name = self._cfg.tunnel.name
        if not name:
            raise ConfigError("tunnel.name not set")
        chosen = self.choose(method, api=api, cert=cert)
        plan = (f"Rotate the connector credential of tunnel {name!r} via {chosen}: "
                + ("PATCH a new tunnel_secret, cut existing connectors" if chosen == "api" else
                   f"create a new tunnel '{name}-<date>', re-route {self._cfg.tunnel.hostname}, delete the old tunnel")
                + ". Continue?")
        if not confirm(plan):
            raise UserAbortError("rotation not confirmed")
        self._preflight()
        new_name = name
        if chosen == "api":
            assert api is not None
            _acct, tid = await api.find_tunnel(name)
            secret = secrets.token_bytes(32)
            b64 = base64.b64encode(secret).decode()
            data = json.dumps({"AccountTag": _acct, "TunnelSecret": b64, "TunnelID": tid}).encode()
            await api.rotate_tunnel_secret(tid, b64)
            self._store_credential(data)  # old secret is dead now: persist immediately
            await api.cut_connections(tid)
        else:
            assert cert is not None and self._cert_ops is not None
            new_name = f"{name}-{self._clock.now():%Y%m%d}"
            _tid, data = await self._cert_ops.create_with_cert(new_name, cert)
            self._store_credential(data)
            await self._cert_ops.route_dns_overwrite(new_name, self._cfg.tunnel.hostname, cert)
            await self._cert_ops.delete_tunnel(name, cert)
        line = None
        if new_name != name:
            try:
                self._store.save(self._cfg.model_copy(update={
                    "tunnel": self._cfg.tunnel.model_copy(update={"name": new_name})}))
            except (CsbError, OSError):
                line = f"csb config set tunnel.name {new_name}"
        state = {k: v for k, v in self._store.read_state().items() if k != "unreadable"}
        state.pop("tunnel_credential_destroyed", None)
        self._store.write_state(state)
        await self._audit.append("TunnelCredentialRotated", {
            "method": chosen, "tunnel": new_name, "at": self._clock.now().isoformat()})
        restarted = False
        if state.get("enabled") and not state.get("panic_locked"):
            await self._tunnel.enable_ingress(self._cfg.tunnel.hostname)
            restarted = True
        return RotationReport(chosen, new_name, restarted, line)
