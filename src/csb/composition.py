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
import shutil
import signal
import sys
import tempfile
from collections.abc import Awaitable, Callable, Collection
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

from csb import application as app_uc
from csb import errors as errors_mod
from csb.adapters import jwks_verifier as jv
from csb.adapters.approval_elicitation import ElicitationChannel
from csb.adapters.approval_oob import CliApprovalChannel, Ops, approval_ops
from csb.adapters.audit_file import FileAuditSink
from csb.adapters.builtin_verifier import BuiltinAccessVerifier, builtin_extractor
from csb.adapters.cf_api import CloudflareApiClient
from csb.adapters.client_metadata_http import HttpClientMetadataFetcher
from csb.adapters.clock import SystemClock
from csb.adapters.cloudflared import CloudflaredController
from csb.adapters.control_socket import ControlSocketServer, control_request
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
)
from csb.adapters.service_user import OsServiceUserManager
from csb.adapters.ssh_config_resolver import SshGResolver
from csb.adapters.ssh_openssh import OpenSshExecutor
from csb.adapters.target_installer import OpenSshTargetInstaller
from csb.adapters.totp_file import TotpFileVerifier
from csb.adapters.tunnel_none import NoneTunnelController
from csb.application.doctor import OAuthProbe
from csb.application.oauth_service import OAuthServiceImpl
from csb.config import drift as drift_mod
from csb.config.generators import authorized_keys, gate, service, ssh_config
from csb.config.generators import cloudflared as cloudflared_gen
from csb.config.loader import config_hash, expand, validate_semantics
from csb.config.schema import OAUTH_AS_METADATA_PATH, AliasCfg, Config
from csb.config.store import TomlConfigStore
from csb.domain import redirects
from csb.errors import ConfigError, CsbError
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


def build_oauth(cfg: Config, state_dir: Path, bus: Any, clock: Clock) -> tuple[OAuthServiceImpl, TotpVerifier, SqliteOAuthStore]:
    """Store + TOTP + CIMD fetcher + service for auth.provider=builtin. The fetcher never follows redirects (O18)."""
    b = cfg.auth.builtin
    owner = service_owner(cfg) if os.geteuid() == 0 else None  # chown honoured only as root
    store = SqliteOAuthStore(_under(b.store_path, state_dir))
    totp = TotpFileVerifier(_under(b.totp_secret_file, state_dir), owner=owner)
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
    def _write(priv: Path, pub: Path) -> str:
        from cryptography.hazmat.primitives import serialization as ser
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        k = Ed25519PrivateKey.generate()
        priv.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        pem = k.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.OpenSSH, ser.NoEncryption())
        line = k.public_key().public_bytes(ser.Encoding.OpenSSH, ser.PublicFormat.OpenSSH).decode() + f" csb-bridge@{platform.node()}"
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
    # Always under the state dir: the systemd unit sandbox (ProtectHome=tmpfs) hides /run/user, so a
    # $XDG_RUNTIME_DIR socket would be invisible to the CLI; BindPaths shares the state dir.
    return state_dir / "run" / CONTROL_SOCKET_NAME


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
    oauth, totp, ostore = build_oauth(cfg, sd, bus, clock) if cfg.auth.provider == "builtin" else (None, None, None)
    verifier = AUTH_PROVIDERS[cfg.auth.provider](cfg, httpx.AsyncClient(follow_redirects=False), **({"service": oauth} if oauth else {}))
    ssh_cfg_path = sd / "ssh" / "config"
    ssh = OpenSshExecutor(cfg.ssh, cfg.aliases, ssh_cfg_path)
    host = cfg.tunnel.hostname
    keys = FileKeyStore(expand(cfg.ssh.key_path))

    book = app_uc.ApprovalBook(clock)
    decide = app_uc.DecideApproval(book=book, clock=clock, bus=bus)
    state = app_uc.BridgeStateService(store)
    bridge = app_uc.SetBridgeState(store=store, clock=clock, bus=bus, tunnel=tunnel, hostname=host, cancel_pending=decide.cancel_all,
                                oauth=oauth, revoke_grants_on_off=cfg.auth.builtin.revoke_grants_on_off)
    idle = app_uc.IdleMonitor(idle_minutes=cfg.bridge.idle_auto_off_minutes, clock=clock, state=state,
                              pending_count=book.pending_count, disable=lambda actor: bridge.disable(actor=actor))
    panic = app_uc.Panic(store=store, clock=clock, bus=bus, tunnel=tunnel, hostname=host, cancel_pending=decide.cancel_all,
                         revoke_key=keys.revoke, aliases=sorted(cfg.aliases), oauth=oauth)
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
        stop_tunnel=tunnel.stop, disable_ingress=lambda: tunnel.disable_ingress(host),
        oauth_gc=oauth.gc if oauth else None)
    return App(cfg, store, clock, bus, audit, ssh, tunnel, verifier, channels, notifiers, state, bridge, panic, status,
               decide, drift, apply_cfg, aliases, targets, app_uc.TunnelAdmin(cfg=cfg, tunnel=tunnel),
               app_uc.KeyAdmin(keys=keys, store=store), facade, serve_uc, cli, egress, oauth, totp, ostore)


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

    ops: Ops = {"on": on, "off": off, "panic": panic, "status": status, **oauth_ops(app)}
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
                        "created_at": _iso(t.created_at), "expires_at": _iso(t.expires_at), "code": t.consent_code})
        return out

    async def sessions(a: dict[str, Any], uid: int) -> Any:
        return [{"grant_id": v.grant.grant_id, "client_id": v.grant.client_id, "client_name": v.client_name, "client_kind": v.client_kind,
                 "created_at": _iso(v.grant.created_at), "expires_at": _iso(v.grant.expires_at),
                 "last_used_at": _iso(v.grant.last_used_at), "revoked_at": _iso(v.grant.revoked_at)} for v in await svc().list_sessions()]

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

    return {"consent": consent, "consent_deny": consent_deny, "consents": consents, "sessions": sessions, "revoke": revoke, "unlock": unlock,
            "totp_enroll": totp_enroll, "totp_reset": totp_reset, "totp_confirm": totp_confirm, "totp_show_uri": totp_show_uri}


_LOCAL_OAUTH = frozenset({"consents", "sessions", "revoke", "unlock"})  # sqlite is multi-process safe; `consent` needs the server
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
                     public_hostname=cfg.tunnel.hostname, clock=app.clock, publish=app.bus.publish, **extra)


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

    def totp_problems() -> list[str]:
        p = _under(b.totp_secret_file, app.store.state_dir())
        if app.totp is None or not app.totp.enrolled():
            return [f"TOTP not enrolled (run `csb auth totp enroll`): {p}"]
        out = mode_owner(p, "totp secret")
        if not app.totp.confirmed():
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
