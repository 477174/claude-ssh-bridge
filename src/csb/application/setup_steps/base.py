"""Shared pieces of the setup steps: dependency bundle, Step base (SetupHost/ConfigState are ports, Amendment 11)."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from csb.config.schema import Config
from csb.ports import (
    ConfigState,
    DaemonControl,
    HostProbe,
    HostProvisioner,
    LegacyReport,
    SetupContext,
    SetupHost,
    SetupPrompter,
    StepState,
)

DONE = StepState("done")


def done(detail: str = "") -> StepState:
    return StepState("done", detail)


def pending(detail: str = "") -> StepState:
    return StepState("pending", detail)


def blocked(detail: str, fix_hint: str) -> StepState:
    return StepState("blocked", detail, fix_hint)


class Migrator(Protocol):
    """application.migrate_legacy.MigrateLegacy (injected: setup_steps must not import it, it imports setup_steps.render)."""
    def needs_relocation(self, ctx: SetupContext) -> bool: ...
    async def run(self, ctx: SetupContext, *, dry_run: bool = False) -> LegacyReport | None: ...


@dataclass(frozen=True, slots=True)
class Deps:
    prompter: SetupPrompter
    probe: HostProbe
    prov: HostProvisioner
    daemon: DaemonControl
    host: SetupHost
    migrate: Migrator | None = None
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


__all__ = ["DONE", "ConfigState", "Deps", "Migrator", "SetupHost", "Step", "blocked", "cfg_of", "done", "pending"]
