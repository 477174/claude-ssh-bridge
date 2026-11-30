"""Composition root: the ONLY module importing adapters. Provider registries are keyed by config names; everything
is wired from the loaded config (SSOT). CLI entry points: build(), serve(), run_op(), control_socket_path()."""
from __future__ import annotations

import asyncio
import contextlib
import inspect
import ipaddress
import os
import shutil
import signal
import socket
import sys
import tempfile
from collections.abc import Awaitable, Callable, Collection
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import httpx

from csb import application as app_uc
from csb import errors as errors_mod
from csb.adapters import jwks_verifier as jv
from csb.adapters.approval_elicitation import ElicitationChannel
from csb.adapters.approval_oob import CliApprovalChannel, Ops, approval_ops
from csb.adapters.audit_file import FileAuditSink
from csb.adapters.clock import SystemClock
from csb.adapters.cloudflared import CloudflaredController
from csb.adapters.control_socket import ControlSocketServer, control_request
from csb.adapters.event_bus import InProcessEventBus
from csb.adapters.mcp_server import McpServer, build_app
from csb.adapters.notify_ntfy import NtfyNotifier
from csb.adapters.notify_telegram import TelegramNotifier
from csb.adapters.notify_webhook import WebhookNotifier
from csb.adapters.service_user import OsServiceUserManager
from csb.adapters.ssh_config_resolver import SshGResolver
from csb.adapters.cf_api import CloudflareApiClient
from csb.adapters.process_supervisor import ForegroundSupervisor, LaunchdSupervisor, SystemdUserSupervisor
from csb.adapters.ssh_openssh import OpenSshExecutor
from csb.adapters.target_installer import OpenSshTargetInstaller
from csb.adapters.tunnel_none import NoneTunnelController
from csb.config import drift as drift_mod
from csb.config.generators import authorized_keys, cloudflared as cloudflared_gen, gate, service, ssh_config
from csb.config.loader import config_hash, expand, validate_semantics
from csb.config.schema import AliasCfg, Config
from csb.config.store import TomlConfigStore
from csb.errors import ConfigError, CsbError
from csb.ports import (
    AccessVerifier, ApprovalChannel, AuditSink, Clock, CloudflareApi, ConfigStore, Notifier, ProcessSupervisor,
    ServiceUserManager, SshConfigResolver, SshExecutor, TunnelController,
)

EGRESS_CACHE_S = 60.0
EGRESS_ECHO_TIMEOUT_S = 5.0
CONTROL_SOCKET_NAME = "control.sock"
KEY_REVOKED_SUFFIX = ".revoked"
SERVICE_NAME = "csb"

# ---------------- provider registries (config name -> factory) ----------------
TunnelFactory = Callable[[Config, Path], TunnelController]


def _tunnel_cloudflare(cfg: Config, state_dir: Path) -> TunnelController:
    t = cfg.tunnel
    return CloudflaredController(
        bin=t.bin, tunnel_name=t.name or "", credentials_file=expand(t.credentials_file) if t.credentials_file else None,
        state_dir=state_dir, render=lambda enabled: cloudflared_gen.render(cfg, config_hash(cfg), enabled=enabled))


TUNNEL_PROVIDERS: dict[str, TunnelFactory] = {
    "cloudflare": _tunnel_cloudflare,
    "none": lambda cfg, state_dir: NoneTunnelController(cfg.server.port),
}


def _auth_cloudflare(cfg: Config, client: httpx.AsyncClient) -> AccessVerifier:
    if not cfg.auth.team_domain:
        raise ConfigError("auth.team_domain required for cloudflare_access")
    return jv.CloudflareAccessVerifier(cfg.auth, client)  # type: ignore[no-any-return]


def _auth_oidc(cfg: Config, client: httpx.AsyncClient) -> AccessVerifier:
    if not cfg.auth.issuer or not cfg.auth.jwks_url:
        raise ConfigError("auth.issuer and auth.jwks_url required for oidc_jwt")
    return jv.OidcJwtVerifier(cfg.auth, client)  # type: ignore[no-any-return]


AUTH_PROVIDERS: dict[str, Callable[[Config, httpx.AsyncClient], AccessVerifier]] = {
    "cloudflare_access": _auth_cloudflare,
    "oidc_jwt": _auth_oidc,
}

APPROVAL_CHANNELS: dict[str, Callable[[Config, Path, Clock], ApprovalChannel]] = {
    "elicitation": lambda cfg, state_dir, clock: ElicitationChannel(clock),
    "cli": lambda cfg, state_dir, clock: CliApprovalChannel(state_dir, clock),
}


AUTH_VALIDATORS: dict[str, Callable[[Config], None]] = {  # provider-specific config hooks (fail closed)
    "cloudflare_access": lambda cfg: jv.validate_config(cfg.auth),
    "oidc_jwt": lambda cfg: jv.validate_config(cfg.auth),
}


def validate_providers(cfg: Config) -> None:
    """Every selected provider's validate hook; unknown provider/channel => ConfigError. Used by build(), `config validate`, init."""
    split_channels(cfg)
    for reg, key, what in ((TUNNEL_PROVIDERS, cfg.tunnel.provider, "tunnel"), (AUTH_PROVIDERS, cfg.auth.provider, "auth")):
        if key not in reg:
            raise ConfigError(f"unknown {what} provider {key!r}")
    AUTH_VALIDATORS[cfg.auth.provider](cfg)
    for n in split_channels(cfg)[1]:
        NOTIFIERS[n](cfg)  # missing [approval.<n>] section => ConfigError


def build_cf_api(token: str, account_id: str | None, *, dry_run: bool) -> CloudflareApi:
    return CloudflareApiClient(token, account_id, dry_run=dry_run)


def build_ssh_resolver(ssh_bin: str = "ssh") -> SshConfigResolver:
    return SshGResolver(ssh_bin)


def build_service_user_manager(confirm: Callable[[str], Awaitable[bool]]) -> ServiceUserManager:
    return OsServiceUserManager(confirm)


def _need(sub: Any, name: str) -> Any:
    if sub is None:
        raise ConfigError(f"approval.channels lists {name!r} but [approval.{name}] is not configured")
    return sub


NOTIFIERS: dict[str, Callable[[Config], Notifier]] = {
    "ntfy": lambda cfg: NtfyNotifier(_need(cfg.approval.ntfy, "ntfy")),
    "telegram": lambda cfg: TelegramNotifier(_need(cfg.approval.telegram, "telegram")),
    "webhook": lambda cfg: WebhookNotifier(_need(cfg.approval.webhook, "webhook")),  # notify-only
}

SUPERVISORS: dict[str, Callable[[Path], ProcessSupervisor]] = {
    "systemd_user": lambda state_dir: SystemdUserSupervisor(),
    "launchd": lambda state_dir: LaunchdSupervisor(),
    "foreground": lambda state_dir: ForegroundSupervisor(state_dir),
}


def build_supervisor(name: str, state_dir: Path) -> ProcessSupervisor:
    if name not in SUPERVISORS:
        raise ConfigError(f"unknown supervisor {name!r}; known: {', '.join(sorted(SUPERVISORS))}")
    return SUPERVISORS[name](state_dir)


def default_supervisor() -> str:
    return "launchd" if sys.platform == "darwin" else "systemd_user" if sys.platform.startswith("linux") else "foreground"


def split_channels(cfg: Config) -> tuple[list[str], list[str]]:
    """(approval channel names, notifier names) in config order; unknown name => ConfigError."""
    ch, nf = [], []
    for n in cfg.approval.channels:
        if n in APPROVAL_CHANNELS:
            ch.append(n)
        elif n in NOTIFIERS:
            nf.append(n)
        else:
            raise ConfigError(f"unknown approval channel {n!r}")
    if not ch:
        raise ConfigError("approval.channels needs at least one of: " + ", ".join(sorted(APPROVAL_CHANNELS)))
    return ch, nf


# ---------------- helpers ----------------
class EgressIp:
    """Current public egress IP from `[bridge] egress_check_url` (https GET, plain-text IP), cached. Fail closed: any problem,
    an empty URL or a non-IP body => None (callers refuse aliases with from= restrictions, reason "unknown")."""

    def __init__(self, clock: Clock, url: str) -> None:
        self._clock, self._url = clock, url
        self._cache: tuple[float, str | None] | None = None

    async def __call__(self, alias: str, a: AliasCfg) -> str | None:
        now = self._clock.monotonic()
        if self._cache is not None and now - self._cache[0] < EGRESS_CACHE_S:
            return self._cache[1]
        ip = await self._resolve(self._url)
        self._cache = (now, ip)
        return ip

    @staticmethod
    async def _resolve(url: str) -> str | None:
        if not url:
            return None
        try:
            async with httpx.AsyncClient(timeout=EGRESS_ECHO_TIMEOUT_S, follow_redirects=False) as c:
                r = await c.get(url)
            r.raise_for_status()
            return str(ipaddress.ip_address(r.text.strip()))
        except (OSError, httpx.HTTPError, ValueError):
            return None


class FileKeyStore:
    """Bridge ed25519 key on disk (0600). Pure-python (cryptography), no subprocess."""

    def __init__(self, key_path: Path) -> None:
        self._p = key_path

    @property
    def _pub(self) -> Path:
        return Path(str(self._p) + ".pub")

    @staticmethod
    def _write(priv: Path, pub: Path) -> str:
        from cryptography.hazmat.primitives import serialization as ser
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        k = Ed25519PrivateKey.generate()
        priv.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        pem = k.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.OpenSSH, ser.NoEncryption())
        line = k.public_key().public_bytes(ser.Encoding.OpenSSH, ser.PublicFormat.OpenSSH).decode() + f" csb-bridge@{socket.gethostname()}"
        for path, data, mode in ((priv, pem, 0o600), (pub, (line + "\n").encode(), 0o644)):
            path.unlink(missing_ok=True)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
            with os.fdopen(fd, "wb") as f:
                f.write(data)
        return line

    def generate(self, *, force: bool) -> str:
        if self._p.exists() and not force:
            raise ConfigError(f"bridge key exists at {self._p}; use --force to replace")
        return self._write(self._p, self._pub)

    def public_key(self) -> str:
        try:
            return self._pub.read_text(encoding="utf-8").strip()
        except OSError as e:
            raise ConfigError(f"bridge public key not readable: {self._pub}") from e

    def rotate_stage(self) -> str:
        return self._write(Path(str(self._p) + ".new"), Path(str(self._p) + ".new.pub"))

    def rotate_commit(self) -> None:
        new = Path(str(self._p) + ".new")
        if not new.exists():
            raise ConfigError("no staged key; run `csb key rotate` first")
        os.replace(new, self._p)
        os.replace(Path(str(self._p) + ".new.pub"), self._pub)
        Path(str(self._p) + KEY_REVOKED_SUFFIX).unlink(missing_ok=True)

    def revoke(self) -> None:
        if self._p.exists():
            os.chmod(self._p, 0)
            os.replace(self._p, Path(str(self._p) + KEY_REVOKED_SUFFIX))


# ---------------- the wired application ----------------
@dataclass
class App:
    cfg: Config
    store: ConfigStore
    clock: Clock
    bus: app_uc.AuditedBus
    audit: AuditSink
    ssh: SshExecutor
    tunnel: TunnelController
    verifier: AccessVerifier
    channels: list[ApprovalChannel]
    notifiers: list[Notifier]
    state: app_uc.BridgeStateService
    bridge: app_uc.SetBridgeState
    panic: app_uc.Panic
    status: app_uc.Status
    decide: app_uc.DecideApproval
    drift: app_uc.CheckDrift
    config_apply: app_uc.ConfigApply
    aliases: app_uc.AliasAdmin
    targets: app_uc.TargetAdmin
    tunnel_admin: app_uc.TunnelAdmin
    keys: app_uc.KeyAdmin
    facade: app_uc.BridgeFacade
    serve_uc: app_uc.Serve
    cli_channel: CliApprovalChannel | None
    egress: EgressIp

    def service_admin(self, supervisor: str | None = None, *, exec_path: str | None = None) -> app_uc.ServiceAdmin:
        """`csb service install|uninstall|status` (supervisor: systemd_user|launchd|foreground; default per platform)."""
        name = supervisor or default_supervisor()
        sup = build_supervisor(name, self.store.state_dir())
        exe = exec_path or shutil.which("csb") or sys.argv[0]
        render = service.launchd_plist if name == "launchd" else service.systemd_unit
        return app_uc.ServiceAdmin(supervisor=sup, name=SERVICE_NAME, unit_text=lambda: render(
            self.cfg, config_hash(self.cfg), exec_path=exe, config_path=self.store.path(), state_dir=self.store.state_dir()))


def default_config_path() -> Path:
    return Path(os.environ.get("XDG_CONFIG_HOME") or "~/.config").expanduser() / "csb" / "config.toml"


def control_socket_path(state_dir: Path) -> Path:
    rt = os.environ.get("XDG_RUNTIME_DIR")
    return (Path(rt) / "csb" if rt else state_dir / "run") / CONTROL_SOCKET_NAME


def build(config_path: Path | None = None, *, confirm: Callable[[str], Awaitable[bool]] | None = None,
          check_perms: bool = True, state_dir: Path | None = None) -> App:
    store = TomlConfigStore(config_path or default_config_path(), state_dir, check_perms=check_perms)
    cfg: Config = store.load()
    validate_providers(cfg)  # fail closed: provider hooks always run (no exemptions)
    sd = store.state_dir()
    clock = SystemClock()
    audit = FileAuditSink(expand(cfg.audit.path), redact_patterns=cfg.policy.redact_patterns,
                          max_arg_chars=cfg.audit.max_arg_chars, fsync=cfg.audit.fsync, rotate_mb=cfg.audit.rotate_mb)
    bus = app_uc.AuditedBus(InProcessEventBus(), audit)
    ch_names, nf_names = split_channels(cfg)
    channels = [APPROVAL_CHANNELS[n](cfg, sd, clock) for n in ch_names]
    notifiers = [NOTIFIERS[n](cfg) for n in nf_names]
    cli = next((c for c in channels if isinstance(c, CliApprovalChannel)), None)
    if cfg.tunnel.provider not in TUNNEL_PROVIDERS:
        raise ConfigError(f"unknown tunnel provider {cfg.tunnel.provider!r}")
    if cfg.auth.provider not in AUTH_PROVIDERS:
        raise ConfigError(f"unknown auth provider {cfg.auth.provider!r}")
    tunnel = TUNNEL_PROVIDERS[cfg.tunnel.provider](cfg, sd)
    verifier = AUTH_PROVIDERS[cfg.auth.provider](cfg, httpx.AsyncClient(follow_redirects=False))
    ssh_cfg_path = sd / "ssh" / "config"
    ssh = OpenSshExecutor(cfg.ssh, cfg.aliases, ssh_cfg_path)
    host = cfg.tunnel.hostname
    keys = FileKeyStore(expand(cfg.ssh.key_path))

    book = app_uc.ApprovalBook(clock)
    decide = app_uc.DecideApproval(book=book, clock=clock, bus=bus)
    state = app_uc.BridgeStateService(store)
    bridge = app_uc.SetBridgeState(store=store, clock=clock, bus=bus, tunnel=tunnel, hostname=host, cancel_pending=decide.cancel_all)
    idle = app_uc.IdleMonitor(idle_minutes=cfg.bridge.idle_auto_off_minutes, clock=clock, state=state,
                              pending_count=book.pending_count, disable=lambda actor: bridge.disable(actor=actor))
    panic = app_uc.Panic(store=store, clock=clock, bus=bus, tunnel=tunnel, hostname=host, cancel_pending=decide.cancel_all,
                         revoke_key=keys.revoke, aliases=sorted(cfg.aliases))
    approvals = app_uc.RequestApproval(ttl_s=cfg.approval.ttl_s, channels=channels, clock=clock, bus=bus, book=book, decide=decide)
    egress = EgressIp(clock, cfg.bridge.egress_check_url)
    execute = app_uc.ExecuteCommand(cfg=cfg, clock=clock, bus=bus, ssh=ssh, state=state, book=book, approvals=approvals,
                                    decide=decide, idle=idle, egress_ip=egress)
    metrics, cache = app_uc.Metrics(), app_uc.StatusCache()
    app_uc.wire(bus, notify=app_uc.NotifySubscriber(notifiers, clock, cfg.policy.redact_patterns, cfg.audit.max_arg_chars),
                metrics=metrics, cache=cache, idle=idle)
    status = app_uc.Status(state=state, cache=cache, metrics=metrics, pending=book.pending_count, tunnel=tunnel,
                           audit=audit, audit_head=lambda: audit.head_hash)
    facade = app_uc.BridgeFacade(cfg=cfg, execute=execute, state=state, status=status, idle=idle)

    def _ingress_on() -> bool:
        return bool(store.read_state().get("enabled"))

    drift = app_uc.CheckDrift(detect=lambda: drift_mod.detect_drift(cfg, sd, ingress_enabled=_ingress_on()), clock=clock, bus=bus)
    apply_cfg = app_uc.ConfigApply(apply=lambda dry: drift_mod.apply(cfg, sd, ingress_enabled=_ingress_on(), dry_run=dry))

    async def scan(name: str, draft: AliasCfg) -> tuple[str, str]:
        cur: Config = store.load()
        tmp_cfg = cur.model_copy(update={"aliases": {**cur.aliases, name: draft}})
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "config"
            p.write_text(ssh_config.render(tmp_cfg, config_hash(tmp_cfg)), encoding="utf-8")
            return await OpenSshExecutor(cur.ssh, tmp_cfg.aliases, p).scan_host_key(name)

    aliases = app_uc.AliasAdmin(store=store, scan=scan, ssh=ssh, validate=validate_semantics,
                                apply=lambda c: drift_mod.apply(c, sd, ingress_enabled=_ingress_on()))

    async def _refuse(_: str) -> bool:
        return False

    installer = OpenSshTargetInstaller(cfg.aliases, confirm or _refuse, ssh_bin=cfg.ssh.ssh_bin,
                                       allow_any_source={n for n, a in cfg.aliases.items() if a.allow_any_source})

    def payload(alias: str) -> app_uc.TargetPayload:
        a = cfg.aliases[alias]
        line = authorized_keys.render(keys.public_key(), a.egress_cidrs, allow_any_source=a.allow_any_source)
        conf = gate.render_conf("enforce", cfg.policy.deny_patterns, [*cfg.policy.read_allowlist, *a.read_patterns])
        return app_uc.TargetPayload(gate.script(), line, conf)

    targets = app_uc.TargetAdmin(installer=installer, aliases=lambda: set(cfg.aliases), payload=payload)
    serve_uc = app_uc.Serve(
        cfg=cfg, state=state, set_state=bridge, drift=drift, execute=execute, idle=idle, start_tunnel=tunnel.start,
        stop_tunnel=tunnel.stop, disable_ingress=lambda: tunnel.disable_ingress(host))
    return App(cfg, store, clock, bus, audit, ssh, tunnel, verifier, channels, notifiers, state, bridge, panic, status,
               decide, drift, apply_cfg, aliases, targets, app_uc.TunnelAdmin(cfg=cfg, tunnel=tunnel),
               app_uc.KeyAdmin(keys=keys, store=store), facade, serve_uc, cli, egress)


# ---------------- control socket ----------------
def control_ops(app: App) -> Ops:
    async def on(a: dict[str, Any], uid: int) -> Any:
        return asdict(await app.bridge.enable(actor=f"uid:{uid}", clear_panic=bool(a.get("clear_panic"))))

    async def off(a: dict[str, Any], uid: int) -> Any:
        return asdict(await app.bridge.disable(actor=f"uid:{uid}"))

    async def panic(a: dict[str, Any], uid: int) -> Any:
        return asdict(await app.panic.trigger(actor=f"uid:{uid}"))

    async def status(a: dict[str, Any], uid: int) -> Any:
        return {**(await app.status.get()).as_dict(), "server": "running"}

    ops: Ops = {"on": on, "off": off, "panic": panic, "status": status}
    if app.cli_channel is not None:
        ops.update(approval_ops(app.cli_channel))
    else:
        from csb.errors import ApprovalNotFoundError

        async def none_pending(a: dict[str, Any], uid: int) -> Any:
            return []

        async def no_cli(a: dict[str, Any], uid: int) -> Any:
            raise ApprovalNotFoundError("the 'cli' approval channel is not configured")

        ops.update({"pending": none_pending, "approve": no_cli, "deny": no_cli})
    return ops


_ERRORS: dict[str, type[CsbError]] = {
    c.code: c for _, c in inspect.getmembers(errors_mod, inspect.isclass) if issubclass(c, CsbError)}


async def run_op(app: App, op: str, args: dict[str, Any] | None = None) -> Any:
    """CLI helper: control socket first; on/off/panic/status fall back to the local use case when no server runs."""
    path = control_socket_path(app.store.state_dir())
    try:
        reply = await control_request(path, op, args)
    except (OSError, TimeoutError, ValueError):
        local = control_ops(app)
        if op not in ("on", "off", "panic", "status"):
            raise CsbError("server not running; start `csb serve`") from None
        return await local[op](dict(args or {}), os.getuid())
    if reply.get("ok"):
        return reply.get("data")
    err = reply.get("error") or {}
    raise _ERRORS.get(str(err.get("code")), CsbError)(str(err.get("message", "")))


async def serve(config_path: Path | None = None, *, start_enabled: bool = False,
                allowed_uids: Collection[int] | None = None, state_dir: Path | None = None) -> None:
    """`csb serve [--start-enabled]`. Refuses to start on drift/panic-less misconfig; stays locked after panic."""
    app = build(config_path, state_dir=state_dir)
    cfg = app.cfg
    asgi = build_app(app.facade, server=cfg.server, auth=cfg.auth, verifier=app.verifier,
                     extract=jv.token_extractor(cfg.auth), public_hostname=cfg.tunnel.hostname, clock=app.clock,
                     publish=app.bus.publish)
    srv = McpServer(asgi, cfg.server)
    ctl = ControlSocketServer(control_socket_path(app.store.state_dir()), control_ops(app),
                              allowed_uids=allowed_uids if allowed_uids is not None else {os.getuid(), 0})
    await ctl.start()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError, RuntimeError):
            loop.add_signal_handler(sig, srv.stop)
    try:
        await app.serve_uc.run(srv.serve, srv.stop, start_enabled=start_enabled)
    finally:
        await ctl.stop()
