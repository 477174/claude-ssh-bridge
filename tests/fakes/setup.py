"""Fakes of the setup ports (simple model) + a fake remote target for the legacy cleaner. All record mutations in `.calls`; world state lives in `World`."""
from __future__ import annotations

import base64
import re
import tomllib
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from csb.application.setup_steps.base import ConfigState
from csb.config.schema import Config
from csb.errors import CsbError
from csb.ports import CloudflaredInfo, LegacyInventory, LegacyReport

MUTATING = ("ensure_service_user", "install_tree", "write_pointers", "write_config", "install_unit", "install_executor_units", "update_cloudflared",
            "copy_tunnel_credentials", "create_tunnel", "route_dns", "harden", "enrol_totp", "confirm_totp", "set_bridge", "migrate")


@dataclass
class World:
    root: bool = True
    tools_missing: list[str] = field(default_factory=list)
    owner: str = "alice"
    user: bool = False
    install: bool = False
    cf: CloudflaredInfo = field(default_factory=lambda: CloudflaredInfo("/usr/bin/cloudflared", "1.0", "1.0", Path("/root/.cloudflared/cert.pem"), ("example.org",), ()))
    config: ConfigState = field(default_factory=lambda: ConfigState("absent"))
    creds: bool = False
    dns: bool = False
    unit: bool = False
    hardened: bool = False
    totp: bool = False
    alias_ok: dict[str, bool] = field(default_factory=dict)  # default True
    grants: bool = False
    executor_on: bool = False
    bridge: bool = False
    doctor: list[str] = field(default_factory=list)
    wsl: bool = False
    mnt_exposed: bool = False
    ssh_aliases: list[str] = field(default_factory=lambda: ["web", "db"])
    totp_code_ok: str = "123456"
    legacy: LegacyInventory = field(default_factory=lambda: LegacyInventory((), (), False))
    calls: list[tuple] = field(default_factory=list)
    fail: dict[str, Exception] = field(default_factory=dict)  # method name -> error raised


class _Base:
    def __init__(self, w: World) -> None:
        self.w = w

    def _c(self, name: str, *a: object) -> None:
        self.w.calls.append((name, *a))
        if name in self.w.fail:
            raise self.w.fail[name]


class FakeHostProbe(_Base):
    def cloudflared(self) -> CloudflaredInfo:
        return self.w.cf

    async def egress_ip(self) -> str | None:
        return None

    async def ssh_aliases(self) -> Sequence[str]:
        return list(self.w.ssh_aliases)

    def is_wsl(self) -> bool:
        return self.w.wsl

    def mnt_writable_exposed(self) -> bool:
        return self.w.mnt_exposed


class FakeHostProvisioner(_Base):
    def ensure_service_user(self, name: str) -> None:
        self._c("ensure_service_user", name)
        self.w.user = True

    def install_tree(self, user: str) -> Path:
        self._c("install_tree", user)
        self.w.install = True
        return Path("/opt/csb")

    def write_pointers(self, config_path: Path, install_root: Path) -> None:
        self._c("write_pointers", config_path, install_root)

    def write_config(self, user: str, config_path: Path, text: str) -> None:
        self._c("write_config", user, config_path, text)
        self.w.config = ConfigState("ok", Config.model_validate(tomllib.loads(text)))

    def install_unit(self, user: str) -> None:
        self._c("install_unit", user)
        self.w.unit = True

    def install_executor_units(self, owner: str, user: str) -> None:
        self._c("install_executor_units", owner, user)

    def harden(self, *, allow_wsl_automount: bool) -> Sequence[str]:
        self._c("harden", allow_wsl_automount)
        self.w.hardened = True
        return ["ok"]

    def update_cloudflared(self) -> str:
        self._c("update_cloudflared")
        c = self.w.cf
        self.w.cf = CloudflaredInfo("/usr/bin/cloudflared", c.latest or "2.0", c.latest or "2.0", c.cert_pem, c.zones, c.tunnels)
        return self.w.cf.version or ""

    def copy_tunnel_credentials(self, src: Path, user: str) -> Path:
        self._c("copy_tunnel_credentials", src, user)
        self.w.creds = True
        return Path("/home/csb/.local/state/csb/tunnel-credentials.json")

    def create_tunnel(self, name: str) -> tuple[str, Path]:
        self._c("create_tunnel", name)
        p = Path("/run/csb-cred-x/cred.json")
        c = self.w.cf
        self.w.cf = CloudflaredInfo(c.binary, c.version, c.latest, c.cert_pem, c.zones, (*c.tunnels, (name, "tid-1", p)))
        return "tid-1", p

    def route_dns(self, tunnel: str, hostname: str) -> None:
        self._c("route_dns", tunnel, hostname)
        self.w.dns = True


class FakeDaemonControl(_Base):
    def reachable(self) -> bool:
        return True

    async def enrol_totp(self) -> str:
        self._c("enrol_totp")
        return "otpauth://totp/csb?secret=FAKE"

    async def confirm_totp(self, code: str) -> None:
        self._c("confirm_totp", "<redacted>")
        if code != self.w.totp_code_ok:
            raise CsbError("bad code")
        self.w.totp = True


class FakeSetupHost(_Base):
    def is_root(self) -> bool: return self.w.root
    def missing_tools(self) -> Sequence[str]: return list(self.w.tools_missing)
    def owner_name(self) -> str: return self.w.owner
    def service_user_exists(self, name: str) -> bool: return self.w.user
    def install_ok(self, user: str) -> bool: return self.w.install
    def config_state(self, path: Path) -> ConfigState: return self.w.config
    def creds_path(self, user: str, tunnel_name: str) -> Path: return Path(f"/home/{user}/.local/state/csb/tunnel-credentials.json")
    def creds_present(self, user: str, tunnel_name: str) -> bool: return self.w.creds
    def dns_routed(self, hostname: str) -> bool: return self.w.dns
    def unit_ready(self) -> bool: return self.w.unit
    def harden_clean(self, *, allow_wsl_automount: bool) -> bool: return self.w.hardened
    def totp_confirmed(self) -> bool: return self.w.totp
    def legacy_found(self) -> LegacyInventory: return self.w.legacy

    async def alias_test(self, alias: str) -> bool:
        self.w.calls.append(("alias_test", alias, self.w.executor_on))  # not a mutation: restores the executor state itself
        return self.w.alias_ok.get(alias, True)

    async def executor_on(self) -> bool: return self.w.executor_on

    async def set_bridge(self, on: bool) -> None:
        self._c("set_bridge", on)
        self.w.bridge = on
        self.w.executor_on = on

    async def has_grants(self) -> bool: return self.w.grants
    async def doctor_failures(self) -> Sequence[str]: return list(self.w.doctor)


class FakeSetupPrompter:
    """Scripted answers. `calls` records (method, question) only: never the secrets."""

    def __init__(self, *, codes: Sequence[str] = ("123456",), confirms: dict[str, bool] | None = None, texts: dict[str, str] | None = None,
                 checklist_pick: Sequence[str] | None = None, grant_on_wait: World | None = None, wait_result: bool | None = None) -> None:
        self.codes, self.confirms, self.texts = list(codes), confirms or {}, texts or {}
        self.checklist_pick, self.grant_on_wait, self.wait_result = checklist_pick, grant_on_wait, wait_result
        self.calls: list[tuple[str, str]] = []
        self.qr: list[str] = []
        self.notices: list[tuple[str, list[str]]] = []
        self.waited: list[int] = []

    def notice(self, title: str, lines: Sequence[str]) -> None:
        self.calls.append(("notice", title))
        self.notices.append((title, list(lines)))

    def code(self, prompt: str, why: str) -> str:
        self.calls.append(("code", prompt))
        return self.codes.pop(0)

    def text(self, question: str, why: str, default: str | None) -> str:
        self.calls.append(("text", question))
        return self.texts.get(question, default if default is not None else "")

    def confirm(self, question: str, why: str, default: bool) -> bool:
        self.calls.append(("confirm", question))
        return next((v for k, v in self.confirms.items() if k in question), default)

    def checklist(self, question: str, why: str, items: Sequence[tuple[str, str]], preselected: Sequence[str]) -> list[str]:
        self.calls.append(("checklist", question))
        return list(self.checklist_pick if self.checklist_pick is not None else preselected)

    def show_qr(self, uri: str) -> None:
        self.calls.append(("show_qr", ""))
        self.qr.append(uri)

    async def wait_first_grant(self, poll: Callable[[], Awaitable[bool]], timeout_s: int) -> bool:
        self.calls.append(("wait_first_grant", ""))
        self.waited.append(timeout_s)
        if self.grant_on_wait is not None:
            self.grant_on_wait.grants = True
        return await poll() if self.wait_result is None else self.wait_result


class FakeMigrate:
    """application.setup_steps.base.Migrator: records the call; optionally clears the inventory like the real one."""

    def __init__(self, w: World, report: LegacyReport | None = None) -> None:
        self.w, self.report = w, report or LegacyReport((), (), (), False)
        self.dry_runs: list[bool] = []

    async def run(self, ctx, *, dry_run: bool = False):  # noqa: ANN001
        self.w.calls.append(("migrate", dry_run))
        self.dry_runs.append(dry_run)
        if not dry_run:
            self.w.legacy = LegacyInventory((), (), False)
            ctx.answers["migrated"] = True
        return self.report


def make_world_fakes(w: World | None = None):
    w = w or World()
    return w, FakeHostProbe(w), FakeHostProvisioner(w), FakeDaemonControl(w), FakeSetupHost(w)


def mutations(w: World) -> list[tuple]:
    return [c for c in w.calls if c[0] in MUTATING]


# ------------------------------------------------------------------ fake remote target (legacy cleaner)
@dataclass
class FakeTarget:
    """A remote host reachable with `SshRun`. Understands exactly the commands SystemLegacyCleaner emits."""
    authorized_keys: bytes
    reachable: bool = True
    root_files: set[str] = field(default_factory=lambda: {"/usr/local/sbin/csb-gate", "/etc/csb/gate.conf", "/etc/csb/ticket.key", "/var/lib/csb/nonces"})
    files: dict[str, bytes] = field(default_factory=dict)  # backups etc, by "$HOME/.ssh/<name>"
    fail_backup: bool = False
    fail_gate: bool = False
    corrupt_write: Callable[[bytes], bytes] | None = None  # simulates a write that changes non-csb lines
    break_restore: bool = False
    log: list[str] = field(default_factory=list)

    AK = '"$HOME/.ssh/authorized_keys"'

    async def run(self, alias: str, remote: str) -> tuple[int, bytes, str]:
        self.log.append(remote)
        if not self.reachable:
            return 255, b"", "ssh: connect to host: Connection refused"
        if remote == "true":
            return 0, b"", ""
        if m := re.fullmatch(r'base64 < "\$HOME/\.ssh/([^"]+)"', remote):
            data = self.authorized_keys if m[1] == "authorized_keys" else self.files.get(m[1])
            return (0, base64.encodebytes(data), "") if data is not None else (1, b"", "No such file")
        if m := re.fullmatch(r'cp -p "\$HOME/\.ssh/authorized_keys" "\$HOME/\.ssh/([^"]+)"', remote):
            if self.fail_backup:
                return 1, b"", "cp: cannot create"
            self.files[m[1]] = self.authorized_keys
            return 0, b"", ""
        if m := re.fullmatch(r"printf %s (\S*) \| base64 -d > \S+ && cat \S+ > \S+; r=\$\?; rm -f \S+; exit \$r", remote):
            new = base64.b64decode(m[1].strip("'"))
            self.authorized_keys = self.corrupt_write(new) if self.corrupt_write else new
            return 0, b"", ""
        if m := re.fullmatch(r'cat "\$HOME/\.ssh/([^"]+)" > "\$HOME/\.ssh/authorized_keys"', remote):
            if self.break_restore:
                return 1, b"", "disk full"
            self.authorized_keys = self.files[m[1]]
            return 0, b"", ""
        if remote.startswith("S=;"):
            if self.fail_gate:
                return 1, b"", "sudo: a password is required"
            self.root_files.clear()
            return 0, b"", ""
        return 127, b"", f"unexpected command: {remote[:60]}"


__all__ = [
    "FakeDaemonControl", "FakeHostProbe", "FakeHostProvisioner", "FakeMigrate", "FakeSetupHost", "FakeSetupPrompter", "FakeTarget", "World",
    "make_world_fakes", "mutations",
]
