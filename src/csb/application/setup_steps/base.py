"""Shared pieces of the setup steps: the application-level SetupHost detector port, dependency bundle, Step base."""
from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Protocol, runtime_checkable

from csb.config.schema import Config
from csb.ports import (
    DaemonControl,
    HostProbe,
    HostProvisioner,
    SetupContext,
    SetupPrompter,
    SshConfigResolver,
    StepState,
)

DONE = StepState("done")


def done(detail: str = "") -> StepState:
    return StepState("done", detail)


def pending(detail: str = "") -> StepState:
    return StepState("pending", detail)


def blocked(detail: str, fix_hint: str) -> StepState:
    return StepState("blocked", detail, fix_hint)


@dataclass(frozen=True, slots=True)
class ConfigState:
    status: Literal["absent", "invalid", "bad_perms", "ok"]
    cfg: Config | None = None  # set only when status == "ok"
    detail: str = ""


@runtime_checkable
class SetupHost(Protocol):
    """Read-only host/daemon detectors the steps need beyond the frozen ports (implemented by an adapter, wired in composition).
    Only the `*_target`, `ensure_keys` and `alias_test` members act on the world; everything else is side-effect free."""
    def is_root(self) -> bool: ...
    def missing_tools(self) -> Sequence[str]: ...  # systemd, ssh, uv/python
    def owner_name(self) -> str: ...  # the invoking owner (SUDO_USER or current), used for the hostname proposal
    def service_user_exists(self, name: str) -> bool: ...
    def install_ok(self, user: str) -> bool: ...  # tree readable by user, same version as running, install.json + config-path present
    def config_state(self, path: Path) -> ConfigState: ...  # ok requires no placeholders and root:<user> 0640
    def creds_path(self, user: str, tunnel_name: str) -> Path: ...  # where the tunnel credentials live for the service user
    def creds_present(self, user: str, tunnel_name: str) -> bool: ...  # exists, 0600, owned by user
    def dns_routed(self, hostname: str) -> bool: ...
    def unit_ready(self) -> bool: ...  # hardened unit installed, linger, enabled
    def harden_clean(self, *, allow_wsl_automount: bool) -> bool: ...
    def vault_exists(self) -> bool: ...
    def keys_present(self) -> bool: ...  # bridge key + ticket keys in the vault
    async def ensure_keys(self) -> None: ...  # generated inside the daemon (no plaintext on disk)
    def totp_confirmed(self) -> bool: ...
    async def host_key_line(self, alias: str) -> str: ...  # full "<type> <base64>" of the alias' scanned key
    async def target_installed(self, alias: str) -> bool: ...
    async def target_plan(self, alias: str) -> str: ...
    async def install_target(self, alias: str) -> None: ...  # daemon ticket_key_new -> push via owner ssh -> commit local
    async def alias_test(self, alias: str) -> bool: ...
    async def has_grants(self) -> bool: ...  # some MCP client is already authorized
    async def doctor_failures(self) -> Sequence[str]: ...  # one line per FAIL check


@dataclass(frozen=True, slots=True)
class Deps:
    prompter: SetupPrompter
    probe: HostProbe
    prov: HostProvisioner
    daemon: DaemonControl
    host: SetupHost
    resolver: SshConfigResolver
    rerun_command: str = "sudo csb setup"  # exact command shown to a non-root user


class Step:
    id: str = ""
    title: str = ""
    needs: tuple[str, ...] = ()

    def __init__(self, d: Deps) -> None:
        self.d = d

    async def detect(self, ctx: SetupContext) -> StepState:
        raise NotImplementedError

    async def run(self, ctx: SetupContext) -> None:
        raise NotImplementedError

    async def verify(self, ctx: SetupContext) -> StepState:
        return await self.detect(ctx)


def cfg_of(d: Deps, ctx: SetupContext) -> Config | None:
    st = d.host.config_state(ctx.config_path)
    return st.cfg if st.status == "ok" else None
