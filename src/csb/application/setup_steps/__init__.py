"""The wizard steps over ports. `default_steps` builds all steps (the runner topo-sorts)."""
from __future__ import annotations

from csb.ports import (
    DaemonControl,
    HostProbe,
    HostProvisioner,
    SetupOptions,
    SetupPrompter,
    SetupStep,
)

from .base import ConfigState, Deps, Migrator, SetupHost, Step
from .daemon_steps import Connector, Doctor, Totp
from .host_steps import Cloudflared, Install, Legacy, Preflight, ServiceUser, Units
from .net_steps import Aliases, Config, Executor, Tunnel

# ids/order frozen by Amendment 13 §6 (`legacy` first, only when found)
ALL_STEPS: tuple[type[Step], ...] = (Legacy, Preflight, ServiceUser, Install, Cloudflared, Aliases, Executor, Tunnel, Config, Units, Totp,
                                     Connector, Doctor)


def default_steps(probe: HostProbe, prov: HostProvisioner, daemon: DaemonControl, prompter: SetupPrompter, opts: SetupOptions, *,
                  host: SetupHost, migrate: Migrator | None = None, rerun_command: str = "sudo csb setup") -> list[SetupStep]:
    d = Deps(prompter=prompter, probe=probe, prov=prov, daemon=daemon, host=host, migrate=migrate, rerun_command=rerun_command)
    steps: list[SetupStep] = [c(d) for c in ALL_STEPS]
    return [s for s in steps if s.id == "legacy"] if opts.migrate_only else steps


__all__ = ["ALL_STEPS", "ConfigState", "Deps", "Migrator", "SetupHost", "default_steps"]
