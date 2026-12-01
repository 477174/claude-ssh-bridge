"""The wizard steps over ports. `default_steps` builds all steps (the runner topo-sorts)."""
from __future__ import annotations

from csb.ports import (
    DaemonControl,
    HostProbe,
    HostProvisioner,
    SetupOptions,
    SetupPrompter,
    SetupStep,
    SshConfigResolver,
)

from .base import ConfigState, Deps, SetupHost, Step
from .daemon_steps import AliasTest, Connector, Daemon, Doctor, Keys, Targets, Totp
from .host_steps import Cloudflared, Harden, Install, Preflight, ServiceUser, Unit
from .net_steps import Aliases, Config, Creds, Dns, Egress, HostKeys, Tunnel

ALL_STEPS: tuple[type[Step], ...] = (Preflight, ServiceUser, Install, Cloudflared, Aliases, Tunnel, HostKeys, Config, Creds, Dns, Egress, Keys, Unit, Harden,
             Daemon, Totp, Targets, AliasTest, Connector, Doctor)


def default_steps(probe: HostProbe, prov: HostProvisioner, daemon: DaemonControl, prompter: SetupPrompter, opts: SetupOptions, *,
                  host: SetupHost, resolver: SshConfigResolver, rerun_command: str = "sudo csb setup") -> list[SetupStep]:
    d = Deps(prompter=prompter, probe=probe, prov=prov, daemon=daemon, host=host, resolver=resolver, rerun_command=rerun_command)
    return [c(d) for c in ALL_STEPS]


__all__ = ["ALL_STEPS", "ConfigState", "Deps", "SetupHost", "default_steps"]
