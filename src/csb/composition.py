"""Composition root: the ONLY module importing adapters. Provider registries are keyed by config names; everything
is wired from the loaded config (SSOT). CLI entry points: build(), serve(), run_op(), control_socket_path()."""
from __future__ import annotations

import asyncio
import contextlib
import inspect
import logging
import os
import platform
import pwd
import re
import secrets
import shutil
import signal
import sys
import tempfile
import time
from collections.abc import Awaitable, Callable, Collection, Sequence
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

from csb import application as app_uc
from csb import errors as errors_mod
from csb.adapters import gate_probe, root_checks, tunnel_probe, vault_probe
from csb.adapters import jwks_verifier as jv
from csb.adapters import passphrase as passphrase_mod
from csb.adapters.approval_elicitation import ElicitationChannel
from csb.adapters.approval_oob import CliApprovalChannel, Ops, approval_ops
from csb.adapters.audit_file import FileAuditSink
from csb.adapters.builtin_verifier import BuiltinAccessVerifier, builtin_extractor
from csb.adapters.cf_api import CloudflareApiClient
from csb.adapters.client_metadata_http import HttpClientMetadataFetcher
from csb.adapters.clock import SystemClock
from csb.adapters.cloudflared import CloudflaredController
from csb.adapters.control_socket import (
    ControlSocketServer,
    control_request,
    unlock_ops,
    unlock_request,
)
from csb.adapters.daemon_control import run_sync
from csb.adapters.egress_ip import EgressIp
from csb.adapters.event_bus import InProcessEventBus
from csb.adapters.mcp_server import McpServer, build_app
from csb.adapters.notify_ntfy import NtfyNotifier
from csb.adapters.notify_telegram import TelegramNotifier
from csb.adapters.notify_webhook import WebhookNotifier
from csb.adapters.oauth_http import build_oauth_routes, oauth_public_paths, resource_metadata_url
from csb.adapters.oauth_store_sqlite import SqliteOAuthStore
from csb.adapters.process_supervisor import (
    ForegroundSupervisor,
    LaunchdSupervisor,
    SystemdUserSupervisor,
    run_argv,
)
from csb.adapters.secret_vault import FileSecretVault
from csb.adapters.service_user import OsServiceUserManager
from csb.adapters.ssh_agent import OpenSshAgent
from csb.adapters.ssh_config_resolver import SshGResolver
from csb.adapters.ssh_openssh import OpenSshExecutor
from csb.adapters.target_installer import OpenSshTargetInstaller
from csb.adapters.ticket_minter import VaultTicketMinter
from csb.adapters.totp_file import TotpFileVerifier
from csb.adapters.tunnel_none import NoneTunnelController
from csb.application.doctor import OAuthProbe
from csb.application.oauth_service import OAuthServiceImpl
from csb.application.unlock import UnlockService
from csb.config import drift as drift_mod
from csb.config.generators import authorized_keys, gate, service, ssh_config
from csb.config.generators import cloudflared as cloudflared_gen
from csb.config.loader import config_hash, discover_config_path, expand, validate_semantics
from csb.config.schema import OAUTH_AS_METADATA_PATH, AliasCfg, Config
from csb.config.store import TomlConfigStore, forbid_root_state
from csb.domain import redirects
from csb.errors import BridgeLockedError, ConfigError, CsbError, UnlockFailedError
from csb.events import TicketKeyRotated
from csb.messages import NO_VAULT_MSG
from csb.ports import (
    AccessVerifier,
    ApprovalChannel,
    AuditSink,
    Clock,
    CloudflareApi,
    ConfigStore,
    Notifier,
    OAuthService,
    ProcessSupervisor,
    SecretVault,
    ServiceUserManager,
    SshConfigResolver,
    SshExecutor,
    TotpVerifier,
    TunnelController,
)

log = logging.getLogger("csb.composition")
CONTROL_SOCKET_NAME = "control.sock"
KEY_REVOKED_SUFFIX = ".revoked"
SERVICE_NAME = "csb"

# ---------------- provider registries (config name -> factory) ----------------


def _tunnel_cloudflare(cfg: Config, state_dir: Path, vault: FileSecretVault | None = None,
                       runtime_dir: Path | None = None) -> TunnelController:
    t = cfg.tunnel
    cred = expand(t.credentials_file) if t.credentials_file else None
    source: Callable[[], bytes] | None = None
    if vault is not None and runtime_dir is not None and vault.exists():  # H14: tmpfs copy only while ON
        cred, source = runtime_dir / "tunnel-credentials.json", lambda: vault.get("tunnel_credential")
    return CloudflaredController(
        bin=t.bin, tunnel_name=t.name or "", credentials_file=cred, credential_source=source,
        state_dir=state_dir, render=lambda enabled: cloudflared_gen.render(cfg, config_hash(cfg), enabled=enabled))


TUNNEL_PROVIDERS: dict[str, Callable[..., TunnelController]] = {
    "cloudflare": _tunnel_cloudflare,
    "none": lambda cfg, state_dir, vault=None, runtime_dir=None: NoneTunnelController(cfg.server.port),
}


def _auth_cloudflare(cfg: Config, client: httpx.AsyncClient) -> AccessVerifier:
    if not cfg.auth.team_domain:
        raise ConfigError("auth.team_domain required for cloudflare_access")
    return jv.CloudflareAccessVerifier(cfg.auth, client)


def _auth_oidc(cfg: Config, client: httpx.AsyncClient) -> AccessVerifier:
    if not cfg.auth.issuer or not cfg.auth.jwks_url:
        raise ConfigError("auth.issuer and auth.jwks_url required for oidc_jwt")
    return jv.OidcJwtVerifier(cfg.auth, client)


def _auth_builtin(cfg: Config, client: httpx.AsyncClient, service: OAuthService | None = None) -> AccessVerifier:
    if service is None:
        raise ConfigError("auth.provider=builtin needs the OAuth service (use composition.build)")
    return BuiltinAccessVerifier(service)


AUTH_PROVIDERS: dict[str, Callable[..., AccessVerifier]] = {  # (cfg, client[, service]) -> verifier
    "cloudflare_access": _auth_cloudflare,
    "oidc_jwt": _auth_oidc,
    "builtin": _auth_builtin,
}

APPROVAL_CHANNELS: dict[str, Callable[[Config, Path, Clock], ApprovalChannel]] = {
    "elicitation": lambda cfg, state_dir, clock: ElicitationChannel(clock),
    "cli": lambda cfg, state_dir, clock: CliApprovalChannel(state_dir, clock),
}


_BUILTIN_PLACEHOLDER_RE = re.compile(r"todo|placeholder|changeme|<|>|xxx", re.IGNORECASE)  # NB: "example" is a valid test host


def validate_builtin(cfg: Config) -> None:
    """builtin needs only tunnel.hostname (issuer/resource derive from it) + a redirect allowlist. NOT audience/team_domain/allowed_emails."""
    h, b = cfg.tunnel.hostname.strip(), cfg.auth.builtin
    if not h or _BUILTIN_PLACEHOLDER_RE.search(h) or "/" in h or ":" in h or "@" in h or "." not in h and h != "localhost":
        raise ConfigError("tunnel.hostname must be the bare public hostname (no scheme/path/port; placeholder/unset not allowed) for auth.provider=builtin")
    if not b.allowed_redirect_uris and not b.allow_loopback_redirects:
        raise ConfigError("auth.builtin.allowed_redirect_uris is empty (no client could ever authorize)")


AUTH_VALIDATORS: dict[str, Callable[[Config], None]] = {  # provider-specific config hooks (fail closed)
    "cloudflare_access": lambda cfg: jv.validate_config(cfg.auth),
    "oidc_jwt": lambda cfg: jv.validate_config(cfg.auth),
    "builtin": validate_builtin,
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

SUPERVISORS: dict[str, Callable[..., ProcessSupervisor]] = {  # (state_dir, mdwe)
    "systemd_user": lambda state_dir, mdwe=True: SystemdUserSupervisor(mdwe=mdwe),
    "launchd": lambda state_dir, mdwe=True: LaunchdSupervisor(),
    "foreground": lambda state_dir, mdwe=True: ForegroundSupervisor(state_dir),
}


def build_supervisor(name: str, state_dir: Path, mdwe: bool = True) -> ProcessSupervisor:
    if name not in SUPERVISORS:
        raise ConfigError(f"unknown supervisor {name!r}; known: {', '.join(sorted(SUPERVISORS))}")
    return SUPERVISORS[name](state_dir, mdwe)


def default_supervisor() -> str:
    return "launchd" if sys.platform == "darwin" else "systemd_user" if sys.platform.startswith("linux") else "foreground"


def split_channels(cfg: Config) -> tuple[list[str], list[str]]:
    """(approval channel names, notifier names) in config order; unknown name => ConfigError."""
    ch: list[str] = []
    nf: list[str] = []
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


# ---------------- builtin OAuth ----------------
def service_owner(cfg: Config) -> tuple[int, int] | None:
    """(uid, gid) of server.service_user, None if the user does not exist."""
    try:
        pw = pwd.getpwnam(cfg.server.service_user)
    except KeyError:
        return None
    return pw.pw_uid, pw.pw_gid


def _under(p: str, state_dir: Path) -> Path:
    q = expand(p)
    return q if q.is_absolute() else state_dir / q


def build_oauth(cfg: Config, state_dir: Path, bus: Any, clock: Clock, vault: SecretVault | None = None) -> tuple[OAuthServiceImpl, TotpVerifier, SqliteOAuthStore]:
    """Store + TOTP + CIMD fetcher + service for auth.provider=builtin. The fetcher never follows redirects (O18)."""
    b = cfg.auth.builtin
    owner = service_owner(cfg) if os.geteuid() == 0 else None  # chown honoured only as root
    store = SqliteOAuthStore(_under(b.store_path, state_dir))
    totp = TotpFileVerifier(_under(b.totp_secret_file, state_dir), owner=owner, vault=vault)
    fetcher = None
    if b.allowed_client_metadata_urls:
        fetcher = HttpClientMetadataFetcher(
            httpx.AsyncClient(follow_redirects=False, timeout=5.0), b.allowed_client_metadata_urls,
            lambda u: redirects.redirect_allowed(u, b.allowed_redirect_uris, allow_loopback=b.allow_loopback_redirects))
    return OAuthServiceImpl(cfg, store, totp, fetcher, bus, clock), totp, store


def oauth_of(app: App) -> OAuthService:
    if app.oauth is None:
        raise ConfigError("auth.provider is not builtin")
    return app.oauth


# ---------------- helpers ----------------
class FileKeyStore:
    """Bridge ed25519 key on disk (0600). Pure-python (cryptography), no subprocess."""

    def __init__(self, key_path: Path) -> None:
        self._p = key_path

    @property
    def _pub(self) -> Path:
        return Path(str(self._p) + ".pub")

    @staticmethod
    def new_pair() -> tuple[bytes, str]:
        """(private PEM, public authorized_keys line): in memory only."""
        from cryptography.hazmat.primitives import serialization as ser
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        k = Ed25519PrivateKey.generate()
        pem = k.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.OpenSSH, ser.NoEncryption())
        return pem, k.public_key().public_bytes(ser.Encoding.OpenSSH, ser.PublicFormat.OpenSSH).decode() + f" csb-bridge@{platform.node()}"

    @classmethod
    def _write(cls, priv: Path, pub: Path) -> str:
        priv.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        pem, line = cls.new_pair()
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
    oauth: OAuthService | None = None  # auth.provider == "builtin"
    totp: TotpVerifier | None = None
    oauth_store: SqliteOAuthStore | None = None
    vault: FileSecretVault | None = None
    agent: OpenSshAgent | None = None
    unlock_svc: UnlockService | None = None
    minter: VaultTicketMinter | None = None
    idle: app_uc.IdleMonitor | None = None
    book: app_uc.ApprovalBook | None = None
    runtime_dir: Path | None = None
    passphrase: Any = passphrase_mod
    plaintext_secret_paths: dict[str, str] = field(default_factory=dict)
    doctor_extra: list[Callable[[], Awaitable[Sequence[tuple[str, str, str]]]]] = field(default_factory=list)
    loop_ref: dict[str, Any] = field(default_factory=dict)
    pending_consents_n: list[int] = field(default_factory=lambda: [0])
    started_at: float = field(default_factory=time.monotonic)

    def service_admin(self, supervisor: str | None = None, *, exec_path: str | None = None) -> app_uc.ServiceAdmin:
        """`csb service install|uninstall|status` (supervisor: systemd_user|launchd|foreground; default per platform)."""
        name = supervisor or default_supervisor()
        sup = build_supervisor(name, self.store.state_dir(), self.cfg.service.mdwe)
        # delegated from root: PATH still lists root's csb (unreadable by the service user) => the unit must name THIS exe
        exe = exec_path or (os.path.abspath(sys.argv[0]) if os.environ.get("CSB_DELEGATED") else shutil.which("csb") or sys.argv[0])
        render = service.launchd_plist if name == "launchd" else service.systemd_unit
        return app_uc.ServiceAdmin(supervisor=sup, name=SERVICE_NAME, unit_text=lambda: render(
            self.cfg, config_hash(self.cfg), exec_path=exe, config_path=self.store.path(), state_dir=self.store.state_dir()))


def target_payload(cfg: Config, keys: FileKeyStore) -> Callable[[str], app_uc.TargetPayload]:
    def payload(alias: str) -> app_uc.TargetPayload:
        a = cfg.aliases[alias]
        line = authorized_keys.render(keys.public_key(), a.egress_cidrs, allow_any_source=a.allow_any_source)
        conf = gate.render_conf("enforce", cfg.policy.deny_patterns, [*cfg.policy.read_allowlist, *a.read_patterns],
                                alias=alias, skew=cfg.ticket.skew_s)
        return app_uc.TargetPayload(gate.script(), line, conf)
    return payload


class DaemonTicketKeys:
    """TicketKeySource over the control socket (root CLI -> unlocked daemon). Locked / not running => "run `csb on` first"."""
    def __init__(self, sock: Path) -> None:
        self._sock = sock

    async def _call(self, op: str, alias: str) -> Any:
        from csb.errors import BridgeLockedError
        try:
            reply = await control_request(self._sock, op, {"alias": alias})
        except (OSError, TimeoutError, ValueError):
            raise BridgeLockedError("bridge is not running or locked: run `csb on` first") from None
        if reply.get("ok"):
            return reply.get("data")
        err = reply.get("error") or {}
        if err.get("code") == "bridge_locked":
            raise BridgeLockedError("bridge is locked: run `csb on` first")
        raise _ERRORS.get(str(err.get("code")), CsbError)(str(err.get("message", "")))

    async def new(self, alias: str) -> str:
        return str((await self._call("ticket_key_new", alias))["key"])

    async def commit(self, alias: str) -> None:
        await self._call("ticket_key_commit", alias)

    async def abort(self, alias: str) -> None:
        await self._call("ticket_key_abort", alias)


def build_root_targets(config_path: Path | None, confirm: Callable[[str], Awaitable[bool]]) -> app_uc.TargetAdmin:
    """D4: target admin for the ROOT CLI. ssh pushes use root's own ssh config (`--via`); ticket keys come from / go to the
    running unlocked daemon over the control socket. Builds no App and creates nothing under the csb state (nor /root)."""
    store = TomlConfigStore(config_path or default_config_path())
    cfg = store.load()
    installer = OpenSshTargetInstaller(cfg.aliases, confirm, ssh_bin=cfg.ssh.ssh_bin,
                                       allow_any_source={n for n, a in cfg.aliases.items() if a.allow_any_source})
    return app_uc.TargetAdmin(installer=installer, aliases=lambda: set(cfg.aliases),
                              payload=target_payload(cfg, FileKeyStore(expand(cfg.ssh.key_path))),
                              key_source=DaemonTicketKeys(control_socket_path(store.state_dir())))


def default_config_path() -> Path:
    return discover_config_path()


def root_ops() -> Any:
    """`csb service harden` + root doctor checks (adapters.root_checks)."""
    return root_checks


def vault_runtime_dir(cfg: Config) -> Path:
    if cfg.vault.runtime_dir:
        return expand(cfg.vault.runtime_dir)
    base = os.environ.get("XDG_RUNTIME_DIR") or str(Path(tempfile.gettempdir()) / f"csb-{os.getuid()}")
    return Path(base) / "csb"


def control_socket_path(state_dir: Path) -> Path:
    # Always under the state dir: the systemd unit sandbox (ProtectHome=tmpfs) hides /run/user, so a
    # $XDG_RUNTIME_DIR socket would be invisible to the CLI; BindPaths shares the state dir.
    return state_dir / "run" / CONTROL_SOCKET_NAME


def build(config_path: Path | None = None, *, confirm: Callable[[str], Awaitable[bool]] | None = None,
          check_perms: bool = True, state_dir: Path | None = None) -> App:
    store = TomlConfigStore(config_path or default_config_path(), state_dir, check_perms=check_perms)
    cfg: Config = store.load()
    validate_providers(cfg)  # fail closed: provider hooks always run (no exemptions)
    sd = store.state_dir()
    forbid_root_state(sd, cfg.server.service_user)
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
    loop_ref: dict[str, Any] = {}
    emitted: set[Any] = set()

    def emit(ev: Any) -> None:  # vault hook (sync, may run in a worker thread) -> bus
        loop = loop_ref.get("loop")
        if loop is None:
            return
        f = asyncio.run_coroutine_threadsafe(bus.publish(ev), loop)
        emitted.add(f)
        f.add_done_callback(emitted.discard)

    runtime_dir = vault_runtime_dir(cfg)
    plain: dict[str, str] = {"ssh_key": str(expand(cfg.ssh.key_path)),
                             **{f"ticket/{n}": str(expand(cfg.ticket.key_dir) / f"{n}.key") for n in cfg.aliases}}
    if cfg.tunnel.credentials_file:
        plain["tunnel_credential"] = str(expand(cfg.tunnel.credentials_file))
    if cfg.auth.provider == "builtin":
        plain["totp"] = str(_under(cfg.auth.builtin.totp_secret_file, sd))
    vault = FileSecretVault(cfg.vault, clock, vault_dir=expand(cfg.vault.dir), plaintext_paths=plain, emit=emit)
    agent = OpenSshAgent(runtime_dir, agent_bin=cfg.vault.agent_bin)
    cred_tmp = runtime_dir / "tunnel-credentials.json"

    def agent_sock() -> str | None:
        p = agent.socket_path
        if p:
            return p
        s_ = runtime_dir / "agent.sock"  # another process (the server) owns the agent: use its socket while it exists
        return str(s_) if s_.is_socket() else None

    tunnel = (_tunnel_cloudflare(cfg, sd, vault, runtime_dir) if cfg.tunnel.provider == "cloudflare"
              else TUNNEL_PROVIDERS[cfg.tunnel.provider](cfg, sd))

    def _wipe_cred() -> None:
        with contextlib.suppress(OSError):
            cred_tmp.unlink(missing_ok=True)

    unlock_svc = UnlockService(vault, agent, bus, clock, cfg.vault, idle_minutes=cfg.bridge.idle_auto_off_minutes,
                               lock_hooks=[_wipe_cred])
    minter = VaultTicketMinter(vault, cfg.aliases, cfg.ticket, clock)
    oauth, totp, ostore = build_oauth(cfg, sd, bus, clock, vault) if cfg.auth.provider == "builtin" else (None, None, None)
    verifier = AUTH_PROVIDERS[cfg.auth.provider](cfg, httpx.AsyncClient(follow_redirects=False), **({"service": oauth} if oauth else {}))
    ssh_cfg_path = sd / "ssh" / "config"
    ssh = OpenSshExecutor(cfg.ssh, cfg.aliases, ssh_cfg_path, agent_sock=agent_sock)
    host = cfg.tunnel.hostname
    keys = FileKeyStore(expand(cfg.ssh.key_path))

    book = app_uc.ApprovalBook(clock)
    decide = app_uc.DecideApproval(book=book, clock=clock, bus=bus)
    state = app_uc.BridgeStateService(store)
    def need_unlocked() -> None:
        if not vault.exists():
            raise BridgeLockedError(NO_VAULT_MSG)
        if not vault.unlocked:
            raise BridgeLockedError("bridge is locked: run `csb on` and enter the passphrase")

    async def start_tunnel_unlocked() -> None:  # defence in depth: the public tunnel is only ever up when ON+UNLOCKED
        need_unlocked()
        await tunnel.start()

    bridge = app_uc.SetBridgeState(need_unlocked=need_unlocked, store=store, clock=clock, bus=bus, tunnel=tunnel, hostname=host, cancel_pending=decide.cancel_all,
                                oauth=oauth, revoke_grants_on_off=cfg.auth.builtin.revoke_grants_on_off)
    interval = os.environ.get("CSB_TEST_CHECK_INTERVAL_S")
    idle = app_uc.IdleMonitor(idle_minutes=cfg.bridge.idle_auto_off_minutes, clock=clock, state=state,
                              pending_count=book.pending_count, disable=lambda actor: bridge.disable(actor=actor),
                              lock=unlock_svc.lock, **({"check_interval_s": float(interval)} if interval else {}))
    destroy_cred = getattr(tunnel, "destroy_credential", None)
    panic = app_uc.Panic(store=store, clock=clock, bus=bus, tunnel=tunnel, hostname=host, cancel_pending=decide.cancel_all,
                         revoke_key=keys.revoke, aliases=sorted(cfg.aliases), oauth=oauth,
                         destroy_credential=destroy_cred, destroy_tickets=minter.destroy, stop_agent=agent.stop,
                         lock_vault=lambda reason: vault.lock("panic"))
    approvals = app_uc.RequestApproval(ttl_s=cfg.approval.ttl_s, channels=channels, clock=clock, bus=bus, book=book, decide=decide,
                                       grant_channels=cfg.approval.grant_channels,
                                       max_failures=cfg.approval.max_failures, failure_lockout_s=cfg.approval.failure_lockout_s,
                                       allow_inline=lambda a: a in cfg.aliases and cfg.aliases[a].allow_inline_approval)
    egress = EgressIp(clock, cfg.bridge.egress_check_url)
    execute = app_uc.ExecuteCommand(cfg=cfg, clock=clock, bus=bus, ssh=ssh, state=state, book=book, approvals=approvals,
                                    decide=decide, idle=idle, egress_ip=egress, minter=minter, agent_sock=agent_sock)
    metrics, cache = app_uc.Metrics(), app_uc.StatusCache()
    app_uc.wire(bus, notify=app_uc.NotifySubscriber(notifiers, clock, cfg.policy.redact_patterns, cfg.audit.max_arg_chars),
                metrics=metrics, cache=cache, idle=idle)
    pending_consents_n = [0]
    status = app_uc.Status(state=state, cache=cache, metrics=metrics, pending=book.pending_count, tunnel=tunnel,
                           audit=audit, audit_head=lambda: audit.head_hash, vault=vault, idle=idle, clock=clock,
                           window_h=cfg.audit.security_window_h, pending_consents=lambda: pending_consents_n[0])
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

    targets = app_uc.TargetAdmin(installer=installer, aliases=lambda: set(cfg.aliases), payload=target_payload(cfg, keys),
                                 minter=minter, bus=bus, clock=clock)
    serve_uc = app_uc.Serve(
        cfg=cfg, state=state, set_state=bridge, drift=drift, execute=execute, idle=idle, start_tunnel=start_tunnel_unlocked,
        stop_tunnel=tunnel.stop, disable_ingress=lambda: tunnel.disable_ingress(host),
        oauth_gc=oauth.gc if oauth else None)

    def _tunnel_probe() -> Awaitable[Sequence[tuple[str, str, str]]]:
        return _tunnel_checks(cfg, tunnel, cred_tmp if vault.exists() else (expand(cfg.tunnel.credentials_file) if cfg.tunnel.credentials_file else None))

    extra = [gate_probe.build_gate_probe(ssh, lambda: [n for n, a in cfg.aliases.items() if a.target_gate], clock, cfg.ticket.skew_s),
             vault_probe.build_vault_probe(vault, cfg.vault.scrypt_log2_n)]
    if cfg.tunnel.provider == "cloudflare":
        extra.append(_tunnel_probe)
    extra.append(root_doctor_probe(cfg, sd))
    return App(cfg, store, clock, bus, audit, ssh, tunnel, verifier, channels, notifiers, state, bridge, panic, status,
               decide, drift, apply_cfg, aliases, targets, app_uc.TunnelAdmin(cfg=cfg, tunnel=tunnel),
               app_uc.KeyAdmin(keys=keys, store=store), facade, serve_uc, cli, egress, oauth, totp, ostore,
               vault, agent, unlock_svc, minter, idle, book, runtime_dir, passphrase_mod, plain, extra, loop_ref, pending_consents_n)


# ---------------- doctor extras ----------------
_FINDING = {"FAIL": "fail", "WARN": "warn", "SKIP": "ok"}


async def _tunnel_checks(cfg: Config, tunnel: TunnelController, cred: Path | None) -> Sequence[tuple[str, str, str]]:
    out: list[tuple[str, str, str]] = []
    try:
        ver = (await tunnel.status()).cloudflared_version
    except CsbError as e:
        return [("tunnel_version", "warn", f"cannot query cloudflared: {e.code}")]
    prob = tunnel_probe.version_problem(ver, cfg.tunnel.min_version)
    out.append(("tunnel_version", "warn", prob) if prob else ("tunnel_version", "ok", ver or "unknown"))
    fs = tunnel_probe.credential_findings(credentials_file=cred, running_as_root=os.geteuid() == 0)
    for f in fs:
        out.append(("tunnel_credential", _FINDING.get(f.level, "warn"), f.message if f.level != "SKIP" else f"skipped: {f.message}"))
    if not fs:
        out.append(("tunnel_credential", "ok", "no stray credential copies"))
    return out


def root_doctor_probe(cfg: Config, state_dir: Path) -> Callable[[], Awaitable[Sequence[tuple[str, str, str]]]]:
    """H3/H7/H11 root checks merged into doctor; non-root => skipped (reported ok/skipped)."""
    async def probe() -> Sequence[tuple[str, str, str]]:
        names = ("mnt_writable", "unit_inaccessible_paths", "unit_exposure")
        if os.geteuid() != 0:
            return [(n, "ok", "skipped (needs root)") for n in names]
        user = cfg.server.service_user
        unit = Path(service_unit_dir(user)) / f"{SERVICE_NAME}.service"
        res = [await root_checks.check_mnt_writable(run_argv, user)]
        res.append(root_checks.check_unit_text(unit.read_text(encoding="utf-8")) if unit.is_file()
                   else root_checks.skipped("unit_inaccessible_paths"))
        res.append(await root_checks.check_exposure(run_argv, f"{SERVICE_NAME}.service")
                   if unit.is_file() else root_checks.skipped("unit_exposure"))
        return [(r.name, {"skip": "ok", "ok": "ok", "warn": "warn", "fail": "fail"}[r.status],
                 r.detail if r.status != "skip" else f"skipped: {r.detail}") for r in res]
    return probe


def service_unit_dir(user: str) -> str:
    try:
        return str(Path(pwd.getpwnam(user).pw_dir) / ".config" / "systemd" / "user")
    except KeyError:
        return str(Path.home() / ".config" / "systemd" / "user")


# ---------------- control socket ----------------
def control_ops(app: App) -> Ops:
    async def on(a: dict[str, Any], uid: int) -> Any:
        return asdict(await app.bridge.enable(actor=f"uid:{uid}", clear_panic=bool(a.get("clear_panic"))))

    async def off(a: dict[str, Any], uid: int) -> Any:
        try:
            return asdict(await app.bridge.disable(actor=f"uid:{uid}"))
        finally:  # H14: off also locks (agent killed, tmpfs credential deleted, vault wiped)
            if app.unlock_svc is not None:
                app.unlock_svc.lock("off")

    async def panic(a: dict[str, Any], uid: int) -> Any:
        return asdict(await app.panic.trigger(actor=f"uid:{uid}", keep_tunnel_credential=bool(a.get("keep_tunnel_credential"))))

    async def status(a: dict[str, Any], uid: int) -> Any:
        return await status_dict(app)

    pending_keys: dict[str, str] = {}

    def root_only(uid: int, op: str) -> None:
        if uid != 0:
            raise ConfigError(f"{op} is only available to root (the owner's `csb target ...`)")

    async def ticket_key_new(a: dict[str, Any], uid: int) -> Any:
        """D4: fresh key for the root CLI to push to the target; held here (never stored) until `ticket_key_commit`."""
        from csb.errors import AliasNotAllowedError, BridgeLockedError
        root_only(uid, "ticket_key_new")
        alias = str(a.get("alias", ""))
        if alias not in app.cfg.aliases:
            raise AliasNotAllowedError(f"alias {alias!r} is not configured", alias=alias)
        if app.vault is None or not app.vault.unlocked:
            raise BridgeLockedError("bridge is locked: run `csb on` first")
        pending_keys[alias] = secrets.token_hex(32)
        return {"key": pending_keys[alias]}

    async def ticket_key_commit(a: dict[str, Any], uid: int) -> Any:
        from csb.errors import TicketError
        root_only(uid, "ticket_key_commit")
        alias = str(a.get("alias", ""))
        key = pending_keys.get(alias)
        if key is None or app.minter is None:
            raise TicketError("no pending ticket key for this alias", alias=alias)
        app.minter.rotate(alias, key)  # vault put (BridgeLockedError if it locked meanwhile: pending key kept for a retry)
        pending_keys.pop(alias, None)
        await app.bus.publish(TicketKeyRotated(at=app.clock.now(), alias=alias, action="rotated"))
        return {"committed": True}

    async def ticket_key_abort(a: dict[str, Any], uid: int) -> Any:
        root_only(uid, "ticket_key_abort")
        pending_keys.pop(str(a.get("alias", "")), None)
        return {"aborted": True}

    async def keys_ensure(a: dict[str, Any], uid: int) -> Any:
        """Setup wizard (Amendment 11): bridge key + one ticket key per alias, generated INSIDE the unlocked daemon (vault only, no plaintext key
        on disk; the .pub line is public). `check`: report only. Idempotent: existing keys are never replaced."""
        from csb.errors import BridgeLockedError
        root_only(uid, "keys_ensure")
        if app.vault is None or app.minter is None or not app.vault.unlocked:
            raise BridgeLockedError("bridge is locked: unlock the vault first")
        v = app.vault

        def have(name: str) -> bool:
            try:
                v.get(name)
            except BridgeLockedError:
                raise
            except CsbError:
                return False
            return True
        need_ssh, need_t = not have("ssh_key"), [n for n in app.cfg.aliases if not have(f"ticket/{n}")]
        if not a.get("check"):
            if need_ssh:
                pem, line = FileKeyStore.new_pair()
                v.put("ssh_key", pem)
                pub = Path(str(expand(app.cfg.ssh.key_path)) + ".pub")
                pub.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                pub.write_text(line + "\n")
                if app.agent is not None:
                    app.agent.start(pem, app.cfg.bridge.idle_auto_off_minutes * 60)
                need_ssh = False
            for n in need_t:
                app.minter.rotate(n)
            need_t = []
        return {"complete": not need_ssh and not need_t, "ssh_key": not need_ssh, "ticket_missing": need_t}

    ops: Ops = {"on": on, "off": off, "panic": panic, "status": status, "keys_ensure": keys_ensure, **oauth_ops(app),
                "ticket_key_new": ticket_key_new, "ticket_key_commit": ticket_key_commit, "ticket_key_abort": ticket_key_abort}
    if app.unlock_svc is not None:
        vault_ops = unlock_ops(app.unlock_svc)
        oauth_unlock = ops.get("unlock")  # `csb auth unlock` (clear login lockouts) shares the name with the vault unlock

        async def unlock(a: dict[str, Any], uid: int) -> Any:
            if "passphrase" in a or oauth_unlock is None:
                return await vault_ops["unlock"](a, uid)
            return await oauth_unlock(a, uid)
        ops.update(vault_ops)
        vault_lock = vault_ops["lock"]

        async def lock(a: dict[str, Any], uid: int) -> Any:
            r = await vault_lock(a, uid)
            if app.state.view().enabled:  # ON requires UNLOCKED: locking cuts ingress too
                await app.bridge.disable(actor=f"uid:{uid}")
            return r
        ops["lock"] = lock
        ops["unlock"] = unlock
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


async def status_dict(app: App) -> dict[str, Any]:
    """StatusReport + the dashboard keys the UI renders (docs/HD-U-PHASE2.md)."""
    now = app.clock.now()
    if app.oauth is not None:
        app.pending_consents_n[0] = len(await app.oauth.pending_consents())
    r = (await app.status.get()).as_dict()
    d: dict[str, Any] = {**r, "server": "running", "locked": r.get("vault") == "LOCKED",
                         "uptime_s": int(time.monotonic() - app.started_at)}
    if r.get("idle"):
        d["idle_elapsed_s"] = int(float(r["idle"]["elapsed_min"]) * 60)
        d["idle_limit_s"] = int(r["idle"]["limit_min"]) * 60
    lc = r.get("last_call")
    if lc:
        d["last_call"] = {**lc, "ts": lc.get("ts") or lc.get("at")}
    t = dict(r.get("tunnel") or {})
    if t:
        cred = app.runtime_dir / "tunnel-credentials.json" if app.runtime_dir else None
        t.update(hostname=app.cfg.tunnel.hostname, version=t.get("cloudflared_version"), min_version=app.cfg.tunnel.min_version,
                 connector_up=bool(t.get("connections")))
        if app.vault is not None and app.vault.exists() and cred is not None:
            t["credential"] = "present" if cred.exists() else "absent"
        d["tunnel"] = t
    au: dict[str, Any] = {"provider": app.cfg.auth.provider}
    if app.totp is not None:
        with contextlib.suppress(CsbError):  # locked vault: state unknown
            au["totp_confirmed"] = bool(app.totp.confirmed())
            au["totp_enrolled"] = bool(app.totp.enrolled())
    if app.oauth_store is not None:
        lo = await app.oauth_store.get_lockout("global")
        if lo.locked_until is not None and lo.locked_until > now:
            au["lockout_until"] = lo.locked_until.isoformat()
        grants = await app.oauth_store.list_grants(active_only=True, now=now)
        soon = timedelta(days=app.cfg.auth.builtin.session_max_age_days) * 0.8
        d["sessions"] = {"count": len(grants), "newest": _iso(max((g.created_at for g in grants), default=None)),
                         "expiring_soon": sum(1 for g in grants if now - g.created_at > soon)}
    d["auth"] = au
    d["vault_present"] = app.vault.exists() if app.vault is not None else None
    if app.book is not None:
        d["pending_approvals"] = [{"id": e.approval.approval_id, "alias": e.approval.alias,
                                   "host": app.cfg.aliases[e.approval.alias].host if e.approval.alias in app.cfg.aliases else "?",
                                   "expires_at": _iso(e.approval.expires_at), "argv": list(e.approval.argv)} for e in app.book.pending()]
    sec = r.get("security")
    if sec:
        d["security"] = {**sec, "window": f"{sec['window_h']}h", "events": sec["counts"]}
    if app.cfg.bridge.egress_check_url:
        cur = await app.egress("", next(iter(app.cfg.aliases.values()))) if app.cfg.aliases else None
        d["egress"] = {"current": cur or "unknown", **({} if cur else {"reason": app.egress.last_error or "unknown"}),
                       "aliases": {n: bool(a.allow_any_source or (cur and _egress_ok(cur, a))) for n, a in app.cfg.aliases.items()}}
    return d


def _egress_ok(ip: str, a: AliasCfg) -> bool:
    from csb.domain.egress import egress_allowed
    return egress_allowed(ip, a.egress_cidrs, a.allow_any_source)


def _iso(d: datetime | None) -> str | None:
    return d.isoformat() if d else None


def oauth_ops(app: App) -> Ops:
    """Builtin OAuth admin ops (JSON-safe). Executed in the server process so the service user owns the TOTP secret/db."""
    def svc() -> OAuthService:
        return oauth_of(app)

    async def consent(a: dict[str, Any], uid: int) -> Any:
        txn = await svc().approve_consent(str(a.get("code", "")), actor=f"uid:{uid}")
        return {"client_id": txn.client_id}

    async def consent_deny(a: dict[str, Any], uid: int) -> Any:
        txn = await svc().deny_consent(str(a.get("code", "")), actor=f"uid:{uid}")
        return {"client_id": txn.client_id}

    async def consents(a: dict[str, Any], uid: int) -> Any:
        out = []
        for t in await svc().pending_consents():
            c = await svc().resolve_client(t.client_id)
            out.append({"client_id": t.client_id, "client_name": c.client_name if c else "", "redirect_host": urlsplit(t.redirect_uri).hostname or "",
                        "created_at": _iso(t.created_at), "expires_at": _iso(t.expires_at), "code": t.consent_code, "remote_addr": t.remote_addr})
        return out

    async def sessions(a: dict[str, Any], uid: int) -> Any:
        return [{"grant_id": v.grant.grant_id, "client_id": v.grant.client_id, "client_name": v.client_name, "client_kind": v.client_kind,
                 "created_at": _iso(v.grant.created_at), "expires_at": _iso(v.grant.expires_at),
                 "last_used_at": _iso(v.grant.last_used_at), "revoked_at": _iso(v.grant.revoked_at)} for v in await svc().list_sessions()]

    async def clients(a: dict[str, Any], uid: int) -> Any:
        impl = svc()
        rows = await impl.list_clients(stale_only=bool(a.get("stale_only")))  # type: ignore[attr-defined]
        return [{**asdict(r), "created_at": _iso(r.created_at), "last_grant_at": _iso(r.last_grant_at)} for r in rows]

    async def revoke_stale(a: dict[str, Any], uid: int) -> Any:
        return {"removed": await svc().revoke_stale_clients(actor=f"uid:{uid}")}  # type: ignore[attr-defined]

    async def revoke(a: dict[str, Any], uid: int) -> Any:
        return {"revoked": await svc().revoke(str(a.get("target", "")), actor=f"uid:{uid}")}

    async def unlock(a: dict[str, Any], uid: int) -> Any:
        await svc().unlock()
        return {"unlocked": True}

    async def _enrol(reset: bool, uid: int) -> Any:
        e = await svc().totp_enrol(reset=reset, actor=f"uid:{uid}")
        return {"secret_b32": e.secret_b32, "otpauth_uri": e.otpauth_uri}

    async def totp_enroll(a: dict[str, Any], uid: int) -> Any:
        return await _enrol(bool(a.get("reset")), uid)

    async def totp_reset(a: dict[str, Any], uid: int) -> Any:
        return await _enrol(True, uid)

    async def totp_confirm(a: dict[str, Any], uid: int) -> Any:
        return {"confirmed": await svc().totp_confirm(str(a.get("code", "")))}

    async def totp_show_uri(a: dict[str, Any], uid: int) -> Any:
        svc()
        assert app.totp is not None
        e = app.totp.show_enrolment()
        return {"secret_b32": e.secret_b32, "otpauth_uri": e.otpauth_uri}

    return {"consent": consent, "consent_deny": consent_deny, "consents": consents, "sessions": sessions, "clients": clients, "revoke_stale": revoke_stale, "revoke": revoke, "unlock": unlock,
            "totp_enroll": totp_enroll, "totp_reset": totp_reset, "totp_confirm": totp_confirm, "totp_show_uri": totp_show_uri}


_LOCAL_OAUTH = frozenset({"consents", "sessions", "clients", "revoke_stale", "revoke", "unlock"})  # sqlite is multi-process safe; `consent` needs the server
_LOCAL_TOTP = frozenset({"totp_enroll", "totp_reset", "totp_confirm", "totp_show_uri"})


def _chown_store(app: App) -> None:
    """A root CLI may have created oauth.db/-wal/-shm: hand them to the service user (best effort)."""
    owner = service_owner(app.cfg)
    if owner is None or os.geteuid() != 0:
        return
    base = _under(app.cfg.auth.builtin.store_path, app.store.state_dir())
    for suffix in ("", "-wal", "-shm"):
        with contextlib.suppress(OSError):
            os.chown(str(base) + suffix, *owner)


def _local_totp_allowed(app: App) -> bool:
    owner = service_owner(app.cfg)
    return os.geteuid() == 0 or owner is None or owner[0] == os.geteuid()


_ERRORS: dict[str, type[CsbError]] = {
    c.code: c for _, c in inspect.getmembers(errors_mod, inspect.isclass) if issubclass(c, CsbError)}


async def run_op(app: App, op: str, args: dict[str, Any] | None = None) -> Any:
    """CLI helper: control socket first; on/off/panic/status fall back to the local use case when no server runs."""
    path = control_socket_path(app.store.state_dir())
    try:
        reply = await control_request(path, op, args)
    except (OSError, TimeoutError, ValueError):
        local = control_ops(app)
        ok = op in ("on", "off", "panic", "status") or (app.oauth is not None and op in _LOCAL_OAUTH | _LOCAL_TOTP)
        if not ok:
            raise CsbError("server not running; start `csb serve`") from None
        if op in _LOCAL_TOTP and not _local_totp_allowed(app):
            raise ConfigError("server not running: TOTP enrolment needs the server (secret must be owned by the service user) or root") from None
        try:
            return await local[op](dict(args or {}), os.getuid())
        finally:
            if app.oauth is not None and op in _LOCAL_OAUTH | _LOCAL_TOTP:
                _chown_store(app)
    if reply.get("ok"):
        return reply.get("data")
    err = reply.get("error") or {}
    raise _ERRORS.get(str(err.get("code")), CsbError)(str(err.get("message", "")))


def build_asgi(app: App) -> Any:
    cfg = app.cfg
    extra: dict[str, Any] = {}
    extract = jv.token_extractor(cfg.auth)
    if app.oauth is not None:
        extract = builtin_extractor
        extra = {"oauth_routes": build_oauth_routes(app.oauth, cfg), "public_paths": oauth_public_paths(app.oauth, cfg),
                 "resource_metadata_url": resource_metadata_url(app.oauth)}
    return build_app(app.facade, server=cfg.server, auth=cfg.auth, verifier=app.verifier, extract=extract,
                     public_hostname=cfg.tunnel.hostname, clock=app.clock, publish=app.bus.publish,
                     trust_cf_connecting_ip=cfg.audit.trust_cf_connecting_ip, tunnel_provider=cfg.tunnel.provider, **extra)


def oauth_doctor_probe(app: App) -> OAuthProbe | None:
    """Read-only builtin checks for `csb doctor` (None unless builtin)."""
    if app.oauth is None:
        return None
    cfg, b = app.cfg, app.cfg.auth.builtin
    owner = service_owner(cfg)

    def mode_owner(p: Path, what: str) -> list[str]:
        try:
            st = p.stat()
        except FileNotFoundError:
            return [f"{what} missing: {p}"]
        out = [f"{what} mode {oct(st.st_mode & 0o777)} != 0600"] if st.st_mode & 0o077 or not st.st_mode & 0o400 else []
        allowed = ({owner[0]} if owner else set()) | ({os.geteuid()} if os.geteuid() != 0 else set())
        if st.st_uid not in allowed:
            out.append(f"{what} owner uid {st.st_uid} is not the service user")
        return out

    def totp_state() -> tuple[bool, bool]:
        """(enrolled, confirmed). The doctor CLI's own vault is locked (the passphrase lives with the daemon): ask the unlocked daemon."""
        assert app.totp is not None
        try:
            return app.totp.enrolled(), app.totp.confirmed()
        except BridgeLockedError:
            reply = run_sync(control_request(control_socket_path(app.store.state_dir()), "status", timeout_s=5))  # OSError => stays "locked"
            au = dict((reply.get("data") or {}).get("auth") or {}) if reply.get("ok") else {}
            if "totp_confirmed" not in au:
                raise
            return bool(au.get("totp_enrolled")), bool(au["totp_confirmed"])

    def totp_problems() -> list[str]:
        p = _under(b.totp_secret_file, app.store.state_dir())
        if app.totp is None:
            return [f"TOTP not enrolled (run `csb auth totp enroll`): {p}"]
        enrolled, confirmed = totp_state()
        if not enrolled:
            return [f"TOTP not enrolled (run `csb auth totp enroll`): {p}"]
        in_vault = app.vault is not None and app.vault.exists()
        out = [] if in_vault else mode_owner(p, "totp secret")  # in the vault there is no file to check
        if not confirmed:
            out.append("TOTP enrolled but not confirmed (run `csb auth totp enroll` to confirm)")
        return out

    def store_problems() -> list[str]:
        return mode_owner(_under(b.store_path, app.store.state_dir()), "oauth store")

    async def metadata_problems() -> list[str]:
        host, out = cfg.tunnel.hostname, []
        issuer, res = f"https://{host}", app.oauth.canonical_resource()  # type: ignore[union-attr]
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=build_asgi(app)), base_url=issuer, follow_redirects=False) as c:
            r = await c.get(OAUTH_AS_METADATA_PATH)
            if r.status_code != 200:
                out.append(f"AS metadata HTTP {r.status_code}")
            else:
                m = r.json()
                if m.get("issuer") != issuer:
                    out.append(f"AS issuer {m.get('issuer')!r} != {issuer}")
                if m.get("code_challenge_methods_supported") != ["S256"]:
                    out.append("AS code_challenge_methods_supported != ['S256']")
            prm_url = resource_metadata_url(app.oauth)  # type: ignore[arg-type]
            r = await c.get(urlsplit(prm_url).path)
            if r.status_code != 200:
                out.append(f"PRM HTTP {r.status_code}")
            elif r.json().get("resource") != res:
                out.append(f"PRM resource {r.json().get('resource')!r} != {res}")
            r = await c.post(cfg.server.path, content=b"{}")
            if r.status_code != 401 or "resource_metadata" not in r.headers.get("www-authenticate", ""):
                out.append(f"unauthenticated POST {cfg.server.path} -> {r.status_code} without resource_metadata challenge")
        return out

    async def lockout_problems() -> list[str]:
        now = app.clock.now()
        out = []
        for key in ("global", *(f"client:{c.client_id}" for c in await app.oauth_store.list_clients())):  # type: ignore[union-attr]
            st = await app.oauth_store.get_lockout(key)  # type: ignore[union-attr]
            if st.locked_until is not None and st.locked_until > now:
                out.append(f"login lockout active ({key}) until {st.locked_until.isoformat()} (`csb auth unlock` to clear)")
        return out

    async def stale_session_problems() -> list[str]:
        now, limit = app.clock.now(), timedelta(days=b.session_max_age_days) * 0.8
        n = len([g for g in await app.oauth_store.list_grants(active_only=True, now=now) if now - g.created_at > limit])  # type: ignore[union-attr]
        return [f"{n} session(s) older than 80% of session_max_age_days={b.session_max_age_days}"] if n else []

    return OAuthProbe(totp_problems=totp_problems, store_problems=store_problems, metadata_problems=metadata_problems,
                      lockout_problems=lockout_problems, stale_session_problems=stale_session_problems)


async def serve(config_path: Path | None = None, *, start_enabled: bool = False,
                allowed_uids: Collection[int] | None = None, state_dir: Path | None = None) -> None:
    """`csb serve [--start-enabled]`. Refuses to start on drift/panic-less misconfig; stays locked after panic."""
    app = build(config_path, state_dir=state_dir)
    cfg = app.cfg
    app.loop_ref["loop"] = asyncio.get_running_loop()
    if app.unlock_svc is not None:
        app.unlock_svc.recover()  # crash/boot: stale agent + credential removed; stay LOCKED
    asgi = build_asgi(app)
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
        if app.unlock_svc is not None:
            app.unlock_svc.lock("stop")


async def unlock_cli(app: App, announce: Callable[[str], None], passphrase: str | None = None, *, tries: int = 3, wait_s: float = 10.0) -> bool:
    """`csb on`: when a daemon runs and the vault is provisioned but locked, prompt (TTY only) and unlock over the control
    socket. Returns True when this call unlocked; False when nothing to do (no vault / no daemon / already unlocked)."""
    if app.vault is None or not app.vault.exists():
        return False
    path = control_socket_path(app.store.state_dir())
    deadline = time.monotonic() + wait_s
    while not path.exists():
        if time.monotonic() > deadline:
            return False
        await asyncio.sleep(0.2)
    try:
        st = await control_request(path, "vault_status")
    except (OSError, TimeoutError, ValueError):
        return False
    data = st.get("data") or {}
    if not st.get("ok") or data.get("unlocked"):
        return False
    if passphrase is None:
        announce(f"Bridge is LOCKED. Enter unlock passphrase (input hidden, {tries} tries):")
    maxf = app.cfg.vault.unlock_max_failures
    for n in range(1, tries + 1):
        pw, passphrase = passphrase or app.passphrase.prompt_unlock(), None
        try:
            reply = await unlock_request(path, pw)
        finally:
            del pw
        if reply.get("ok"):
            return True
        err = reply.get("error") or {}
        if err.get("code") != UnlockFailedError.code:
            raise _ERRORS.get(str(err.get("code")), CsbError)(str(err.get("message", "")))
        announce(f"\u2716 wrong passphrase ({n}/{maxf})")
    raise UnlockFailedError("unlock failed; next: wait for the lockout to pass, then run `csb on` again")


def setup_create_vault(config_path: Path, passphrase: str) -> None:
    """Wizard first run (Amendment 11), executed in a child process AS THE SERVICE USER: the same `secrets_admin.create_vault` use case as
    `csb on` / `csb secrets encrypt`. No-op when the vault exists."""
    from csb.application import secrets_admin
    app = build(config_path)
    if app.vault is None or app.vault.exists():
        return
    secrets_admin.create_vault(app.vault, app.plaintext_secret_paths, passphrase)


def build_setup(opts: Any, prompter: Any, config_path: Path, on_event: Callable[[Any], None] | None = None) -> Any:
    """Wire the `csb setup` runner (Amendment 10/11): real adapters, ports only inside application/setup. Lazy imports: root-only command."""
    from csb.adapters.daemon_control import SocketDaemonControl, run_as_user, service_user_of
    from csb.adapters.host_probe import SystemHostProbe, SystemSetupHost
    from csb.adapters.host_provisioner import SystemHostProvisioner
    from csb.application.setup import SetupRunner
    from csb.application.setup_steps import default_steps
    from csb.events import SetupStepCompleted, SetupStepFailed

    clock, bus = SystemClock(), InProcessEventBus()
    if on_event is not None:
        async def _h(ev: Any) -> None:
            on_event(ev)
        bus.subscribe(SetupStepCompleted, _h)
        bus.subscribe(SetupStepFailed, _h)

    def create_vault(cfg_path: Path, pw: str) -> None:
        run_as_user(service_user_of(cfg_path), setup_create_vault, cfg_path, pw)
    probe, prov = SystemHostProbe(), SystemHostProvisioner()
    daemon = SocketDaemonControl(config_path, create_vault=create_vault)
    host = SystemSetupHost(config_path, probe=probe, daemon=daemon)
    steps = default_steps(probe, prov, daemon, prompter, opts, host=host, resolver=build_ssh_resolver(), rerun_command="sudo csb setup")
    return SetupRunner(steps, prompter, bus, clock)
