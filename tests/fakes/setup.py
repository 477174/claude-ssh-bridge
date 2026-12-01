"""Fakes of the five setup ports + the application SetupHost. All record mutations in `.calls`; world state lives in `World`."""
from __future__ import annotations

from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from csb.application.setup_steps.base import ConfigState
from csb.config.schema import Config
from csb.errors import CsbError, TunnelError
from csb.ports import CloudflaredInfo, HostKeyCheck, PendingConsent

MUTATING = ("ensure_service_user", "install_tree", "write_pointers", "write_config", "install_unit", "harden", "update_cloudflared",
            "copy_tunnel_credentials", "create_tunnel", "route_dns", "start_unlocked", "enrol_totp", "confirm_totp", "decide_consent",
            "install_target", "ensure_keys", "bridge_on")


@dataclass
class World:
    root: bool = True
    tools_missing: list[str] = field(default_factory=list)
    user: bool = False
    install: bool = False
    cf: CloudflaredInfo = field(default_factory=lambda: CloudflaredInfo("/usr/bin/cloudflared", "1.0", "1.0", Path("/root/.cloudflared/cert.pem"), ("example.com",), ()))
    config: ConfigState = field(default_factory=lambda: ConfigState("absent"))
    creds: bool = False
    dns: bool = False
    unit: bool = False
    hardened: bool = False
    vault: bool = False
    daemon_up: bool = False
    locked: bool = True
    keys: bool = False
    totp: bool = False
    installed: set[str] = field(default_factory=set)
    alias_ok: bool = True
    grants: bool = False
    bridge: bool = False
    doctor: list[str] = field(default_factory=list)
    egress: str | None = "198.51.100.7"
    wsl: bool = False
    mnt_exposed: bool = False
    ssh_aliases: list[str] = field(default_factory=lambda: ["web", "db"])
    hostkey_status: str = "match"
    consents: list[PendingConsent] = field(default_factory=list)
    totp_code_ok: str = "123456"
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
        return self.w.egress

    async def ssh_aliases(self) -> Sequence[str]:
        return list(self.w.ssh_aliases)

    async def host_key(self, alias: str) -> HostKeyCheck:
        return HostKeyCheck(alias, "SHA256:fp-" + alias, self.w.hostkey_status)  # type: ignore[arg-type]

    def is_wsl(self) -> bool:
        return self.w.wsl

    def mnt_writable_exposed(self) -> bool:
        return self.w.mnt_exposed


class FakeHostProvisioner(_Base):
    def ensure_service_user(self, name: str) -> None:
        self._c("ensure_service_user", name); self.w.user = True

    def install_tree(self, user: str) -> Path:
        self._c("install_tree", user); self.w.install = True
        return Path("/opt/csb")

    def write_pointers(self, config_path: Path, install_root: Path) -> None:
        self._c("write_pointers", config_path, install_root)

    def write_config(self, user: str, config_path: Path, text: str) -> None:
        self._c("write_config", user, config_path, text)
        import tomllib
        self.w.config = ConfigState("ok", Config.model_validate(tomllib.loads(text)))

    def install_unit(self, user: str) -> None:
        self._c("install_unit", user); self.w.unit = True

    def harden(self, *, allow_wsl_automount: bool) -> Sequence[str]:
        self._c("harden", allow_wsl_automount); self.w.hardened = True
        return ["ok"]

    def update_cloudflared(self) -> str:
        self._c("update_cloudflared")
        c = self.w.cf
        self.w.cf = CloudflaredInfo("/usr/bin/cloudflared", c.latest or "2.0", c.latest or "2.0", c.cert_pem, c.zones, c.tunnels)
        return self.w.cf.version or ""

    def copy_tunnel_credentials(self, src: Path, user: str) -> Path:
        self._c("copy_tunnel_credentials", src, user); self.w.creds = True
        return Path("/var/lib/csb/creds.json")

    def create_tunnel(self, name: str) -> tuple[str, Path]:
        self._c("create_tunnel", name)
        p = Path("/root/.cloudflared/t.json")
        c = self.w.cf
        self.w.cf = CloudflaredInfo(c.binary, c.version, c.latest, c.cert_pem, c.zones, (*c.tunnels, (name, "tid-1", p)))
        return "tid-1", p

    def route_dns(self, tunnel: str, hostname: str) -> None:
        self._c("route_dns", tunnel, hostname); self.w.dns = True


class FakeDaemonControl(_Base):
    def reachable(self) -> bool:
        return self.w.daemon_up

    def locked(self) -> bool:
        return self.w.locked

    async def start_unlocked(self, passphrase: str) -> None:
        self._c("start_unlocked", "<redacted>"); self.w.daemon_up, self.w.locked, self.w.vault = True, False, True

    async def enrol_totp(self) -> str:
        self._c("enrol_totp")
        return "otpauth://totp/csb?secret=FAKE"

    async def confirm_totp(self, code: str) -> None:
        self._c("confirm_totp", "<redacted>")
        if code != self.w.totp_code_ok:
            raise CsbError("bad code")
        self.w.totp = True

    async def pending_consents(self) -> Sequence[PendingConsent]:
        return list(self.w.consents)

    async def decide_consent(self, consent_request_id: str, approve: bool) -> None:
        self._c("decide_consent", consent_request_id, approve)
        self.w.consents = [c for c in self.w.consents if c.consent_request_id != consent_request_id]
        self.w.grants = self.w.grants or approve


class FakeSetupHost(_Base):
    def is_root(self) -> bool: return self.w.root
    def missing_tools(self) -> Sequence[str]: return list(self.w.tools_missing)
    def owner_name(self) -> str: return "alice"
    def service_user_exists(self, name: str) -> bool: return self.w.user
    def install_ok(self, user: str) -> bool: return self.w.install
    def config_state(self, path: Path) -> ConfigState: return self.w.config
    def creds_path(self, user: str, tunnel_name: str) -> Path: return Path(f"/var/lib/{user}/{tunnel_name}.json")
    def creds_present(self, user: str, tunnel_name: str) -> bool: return self.w.creds
    def dns_routed(self, hostname: str) -> bool: return self.w.dns
    def unit_ready(self) -> bool: return self.w.unit
    def harden_clean(self, *, allow_wsl_automount: bool) -> bool: return self.w.hardened
    def vault_exists(self) -> bool: return self.w.vault
    def keys_present(self) -> bool: return self.w.keys
    def totp_confirmed(self) -> bool: return self.w.totp

    async def ensure_keys(self) -> None:
        self._c("ensure_keys"); self.w.keys = True

    async def host_key_line(self, alias: str) -> str: return "ssh-ed25519 AAAA" + alias
    async def target_installed(self, alias: str) -> bool: return alias in self.w.installed
    async def target_plan(self, alias: str) -> str: return f"plan for {alias}"

    async def install_target(self, alias: str) -> None:
        self._c("install_target", alias); self.w.installed.add(alias)

    async def alias_test(self, alias: str) -> bool: return self.w.alias_ok
    async def bridge_on(self) -> None:
        self._c("bridge_on"); self.w.bridge = True

    async def has_grants(self) -> bool: return self.w.grants
    async def doctor_failures(self) -> Sequence[str]: return list(self.w.doctor)


class FakeSetupPrompter:
    """Scripted answers. `calls` records (method, question) only: never the secrets."""

    def __init__(self, *, passphrase: str = "correct horse battery", codes: Sequence[str] = ("123456",), confirms: dict[str, bool] | None = None,
                 texts: dict[str, str] | None = None, checklist_pick: Sequence[str] | None = None, consent: PendingConsent | None = None) -> None:
        self.passphrase, self.codes, self.confirms, self.texts = passphrase, list(codes), confirms or {}, texts or {}
        self.checklist_pick, self.consent = checklist_pick, consent
        self.calls: list[tuple[str, str]] = []
        self.qr: list[str] = []
        self.notices: list[tuple[str, list[str]]] = []
        self.waited: list[int] = []

    def secret_twice(self, prompt: str, why: str) -> str:
        self.calls.append(("secret_twice", prompt)); return self.passphrase

    def secret(self, prompt: str, why: str) -> str:
        self.calls.append(("secret", prompt)); return self.passphrase

    def notice(self, title: str, lines: Sequence[str]) -> None:
        self.calls.append(("notice", title)); self.notices.append((title, list(lines)))

    def code(self, prompt: str, why: str) -> str:
        self.calls.append(("code", prompt)); return self.codes.pop(0)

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
        self.calls.append(("show_qr", "")); self.qr.append(uri)

    async def wait_consent(self, poll: Callable[[], Awaitable[PendingConsent | None]], timeout_s: int) -> PendingConsent | None:
        self.calls.append(("wait_consent", "")); self.waited.append(timeout_s)
        return await poll() if self.consent is None else self.consent


def make_world_fakes(w: World | None = None):
    w = w or World()
    return w, FakeHostProbe(w), FakeHostProvisioner(w), FakeDaemonControl(w), FakeSetupHost(w)


def mutations(w: World) -> list[tuple]:
    return [c for c in w.calls if c[0] in MUTATING]


__all__ = [
    "FakeDaemonControl",
    "FakeHostProbe",
    "FakeHostProvisioner",
    "FakeSetupHost",
    "FakeSetupPrompter",
    "TunnelError",
    "World",
    "make_world_fakes",
    "mutations",
]
