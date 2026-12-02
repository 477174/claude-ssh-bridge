"""Composition root: the ONLY module importing adapters. Provider registries are keyed by config names; everything
is wired from the loaded config (SSOT). CLI entry points: build(), serve(), run_op(), daemon_request(), control_socket_path().
Amendment 13: the daemon never holds keys; commands go to the privileged executor through ExecutorClient (unix socket)."""
from __future__ import annotations

import asyncio
import contextlib
import inspect
import logging
import os
import pwd
import re
import shutil
import signal
import sys
import time
import tomllib
from collections.abc import Awaitable, Callable, Collection, Sequence
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

from csb import application as app_uc
from csb import errors as errors_mod
from csb.adapters import jwks_verifier as jv
from csb.adapters import root_checks, tunnel_probe
from csb.adapters.approval_oob import CliApprovalChannel, Ops, approval_ops
from csb.adapters.audit_file import FileAuditSink
from csb.adapters.builtin_verifier import BuiltinAccessVerifier, builtin_extractor
from csb.adapters.cf_api import CloudflareApiClient
from csb.adapters.client_metadata_http import HttpClientMetadataFetcher
from csb.adapters.clock import SystemClock
from csb.adapters.cloudflared import CloudflaredController
from csb.adapters.control_socket import ControlSocketServer, control_request
from csb.adapters.event_bus import InProcessEventBus
from csb.adapters.executor_client import ExecutorClient
from csb.adapters.mcp_server import McpServer, build_app
from csb.adapters.oauth_http import build_oauth_routes, oauth_public_paths, resource_metadata_url
from csb.adapters.oauth_store_sqlite import SqliteOAuthStore
from csb.adapters.process_supervisor import (
    ForegroundSupervisor,
    LaunchdSupervisor,
    SystemdUserSupervisor,
    run_argv,
)
from csb.adapters.process_supervisor import (
    stop_executor_units as stop_executor_units,  # noqa: PLC0414 - re-exported for cli.runtime
)
from csb.adapters.service_user import OsServiceUserManager
from csb.adapters.totp_file import TotpFileVerifier
from csb.adapters.tunnel_none import NoneTunnelController
from csb.application.doctor import OAuthProbe
from csb.application.oauth_service import OAuthServiceImpl
from csb.config import drift as drift_mod
from csb.config.generators import cloudflared as cloudflared_gen
from csb.config.generators import service
from csb.config.loader import config_hash, discover_config_path, expand, validate_semantics
from csb.config.schema import (
    EXECUTOR_SOCKET_PATH,
    OAUTH_AS_METADATA_PATH,
    SYSTEM_CONFIG_POINTER,
    Config,
)
from csb.config.store import TomlConfigStore, forbid_root_state
from csb.domain import redirects
from csb.errors import ConfigError, CsbError
from csb.ports import (
    AccessVerifier,
    ApprovalChannel,
    AuditSink,
    Clock,
    CloudflareApi,
    ConfigStore,
    ExecutorControl,
    OAuthService,
    ProcessSupervisor,
    ServiceUserManager,
    SshExecutor,
    TotpVerifier,
    TunnelController,
)

log = logging.getLogger("csb.composition")
CONTROL_SOCKET_NAME = "control.sock"
SERVICE_NAME = "csb"

# ---------------- provider registries (config name -> factory) ----------------


def _under(p: str, state_dir: Path) -> Path:
    q = expand(p)
    return q if q.is_absolute() else state_dir / q


def _tunnel_cloudflare(cfg: Config, state_dir: Path) -> TunnelController:
    t = cfg.tunnel
    return CloudflaredController(
        bin=t.bin, tunnel_name=t.name or "", credentials_file=_under(t.credentials_file or "tunnel-credentials.json", state_dir),
        state_dir=state_dir, render=lambda enabled: cloudflared_gen.render(cfg, config_hash(cfg), enabled=enabled, state_dir=state_dir))


TUNNEL_PROVIDERS: dict[str, Callable[[Config, Path], TunnelController]] = {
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

APPROVAL_CHANNELS: dict[str, Callable[[Config, Path, Clock], ApprovalChannel]] = {  # built only when approval.mode != "none"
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
    for reg, key, what in ((TUNNEL_PROVIDERS, cfg.tunnel.provider, "tunnel"), (AUTH_PROVIDERS, cfg.auth.provider, "auth")):
        if key not in reg:
            raise ConfigError(f"unknown {what} provider {key!r}")
    for n in cfg.approval.channels:
        if n not in APPROVAL_CHANNELS:
            raise ConfigError(f"unknown approval channel {n!r}")
    AUTH_VALIDATORS[cfg.auth.provider](cfg)


def build_cf_api(token: str, account_id: str | None, *, dry_run: bool) -> CloudflareApi:
    return CloudflareApiClient(token, account_id, dry_run=dry_run)


def build_service_user_manager(confirm: Callable[[str], Awaitable[bool]]) -> ServiceUserManager:
    return OsServiceUserManager(confirm)


def build_executor_at(config_path: Path) -> ExecutorClient:
    """Executor client for the wizard: socket path from the (possibly not yet written) config, else the frozen default."""
    try:
        return ExecutorClient(str(tomllib.loads(Path(config_path).read_text()).get("executor", {}).get("socket_path", EXECUTOR_SOCKET_PATH)))
    except (OSError, ValueError):
        return ExecutorClient(EXECUTOR_SOCKET_PATH)


def build_executor(cfg: Config) -> ExecutorClient:
    """SshExecutor + ExecutorControl over executor.socket_path. Cheap (no I/O): the owner/root CLI uses it without building an App."""
    return ExecutorClient(cfg.executor.socket_path)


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


# ---------------- builtin OAuth ----------------
def service_owner(cfg: Config) -> tuple[int, int] | None:
    """(uid, gid) of server.service_user, None if the user does not exist."""
    try:
        pw = pwd.getpwnam(cfg.server.service_user)
    except KeyError:
        return None
    return pw.pw_uid, pw.pw_gid


def owner_uid(cfg: Config) -> int | None:
    """uid of executor.owner (allowed on the daemon control socket next to root), None if unset/unknown."""
    try:
        return pwd.getpwnam(cfg.executor.owner).pw_uid if cfg.executor.owner else None
    except KeyError:
        return None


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


# ---------------- the wired application ----------------
@dataclass
class App:
    cfg: Config
    store: ConfigStore
    clock: Clock
    bus: app_uc.AuditedBus
    audit: AuditSink
    ssh: SshExecutor
    executor: ExecutorControl
    tunnel: TunnelController
    verifier: AccessVerifier
    channels: list[ApprovalChannel]
    state: app_uc.BridgeStateService
    bridge: app_uc.SetBridgeState
    panic: app_uc.Panic
    status: app_uc.Status
    drift: app_uc.CheckDrift
    config_apply: app_uc.ConfigApply
    aliases: app_uc.AliasAdmin
    tunnel_admin: app_uc.TunnelAdmin
    facade: app_uc.BridgeFacade
    serve_uc: app_uc.Serve
    cli_channel: CliApprovalChannel | None = None  # only when approval.mode != "none"
    decide: app_uc.DecideApproval | None = None
    oauth: OAuthService | None = None  # auth.provider == "builtin"
    totp: TotpVerifier | None = None
    oauth_store: SqliteOAuthStore | None = None
    idle: app_uc.IdleMonitor | None = None
    book: app_uc.ApprovalBook | None = None
    doctor_extra: list[Callable[[], Awaitable[Sequence[tuple[str, str, str]]]]] = field(default_factory=list)
    loop_ref: dict[str, Any] = field(default_factory=dict)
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


def default_config_path() -> Path:
    return discover_config_path()


def root_ops() -> Any:
    """`csb service harden` + root doctor checks (adapters.root_checks)."""
    return root_checks


def control_socket_path(cfg: Config) -> Path:
    """Next to the executor socket (<executor.socket_path dir>/control.sock): that dir is created by csb-executor.socket (owner:service group,
    sticky 1770, not reachable by others) and bound into the daemon unit, so a NON-root executor owner reaches the daemon too (the state
    dir is service-private)."""
    return Path(cfg.executor.socket_path).parent / CONTROL_SOCKET_NAME


def service_state_dir(cfg: Config, store: ConfigStore) -> Path:
    """State dir of the DAEMON (the service user's), also when the caller is root or the owner: `csb on|off|status` talk to its control socket."""
    pw = None
    with contextlib.suppress(KeyError):
        pw = pwd.getpwnam(cfg.server.service_user)
    if pw is None or pw.pw_uid == os.geteuid():
        return store.state_dir()
    return Path(pw.pw_dir) / ".local" / "state" / "csb"


def build(config_path: Path | None = None, *, confirm: Callable[[str], Awaitable[bool]] | None = None,
          check_perms: bool = True, state_dir: Path | None = None) -> App:
    store = TomlConfigStore(config_path or default_config_path(), state_dir, check_perms=check_perms)
    cfg: Config = store.load()
    validate_providers(cfg)  # fail closed: provider hooks always run (no exemptions)
    sd = store.state_dir()
    forbid_root_state(sd, cfg.server.service_user)
    clock = SystemClock()
    audit = FileAuditSink(_under(cfg.audit.path, sd), redact_patterns=cfg.policy.redact_patterns,
                          max_arg_chars=cfg.audit.max_arg_chars, fsync=cfg.audit.fsync, rotate_mb=cfg.audit.rotate_mb)
    bus = app_uc.AuditedBus(InProcessEventBus(), audit)
    use_approval = cfg.approval.mode != "none"  # "none": no approval code path is even constructed
    channels = [APPROVAL_CHANNELS[n](cfg, sd, clock) for n in cfg.approval.channels] if use_approval else []
    cli = next((c for c in channels if isinstance(c, CliApprovalChannel)), None)
    executor = build_executor(cfg)
    tunnel = TUNNEL_PROVIDERS[cfg.tunnel.provider](cfg, sd)
    oauth, totp, ostore = build_oauth(cfg, sd, bus, clock) if cfg.auth.provider == "builtin" else (None, None, None)
    verifier = AUTH_PROVIDERS[cfg.auth.provider](cfg, httpx.AsyncClient(follow_redirects=False), **({"service": oauth} if oauth else {}))
    host = cfg.tunnel.hostname
    state = app_uc.BridgeStateService(store)

    book = app_uc.ApprovalBook(clock)
    decide = app_uc.DecideApproval(book=book, clock=clock, bus=bus)
    bridge = app_uc.SetBridgeState(store=store, clock=clock, bus=bus, tunnel=tunnel, hostname=host, cancel_pending=decide.cancel_all,
                                   executor=executor, oauth=oauth, revoke_on_off=cfg.bridge.revoke_on_off)
    interval = os.environ.get("CSB_TEST_CHECK_INTERVAL_S")
    idle = app_uc.IdleMonitor(idle_minutes=cfg.bridge.idle_auto_off_minutes, clock=clock, state=state,
                              pending_count=book.pending_count, disable=lambda actor: bridge.disable(actor=actor, reason="idle"),
                              **({"check_interval_s": float(interval)} if interval else {}))
    panic = app_uc.Panic(store=store, clock=clock, bus=bus, tunnel=tunnel, hostname=host, cancel_pending=decide.cancel_all,
                         executor=executor, stop_executor_units=stop_executor_units, oauth=oauth,
                         destroy_credential=getattr(tunnel, "destroy_credential", None))
    approvals = (app_uc.RequestApproval(ttl_s=cfg.approval.ttl_s, channels=channels, clock=clock, bus=bus, book=book, decide=decide,
                                        max_failures=cfg.approval.max_failures, failure_lockout_s=cfg.approval.failure_lockout_s)
                 if use_approval else None)
    execute = app_uc.ExecuteCommand(cfg=cfg, clock=clock, bus=bus, ssh=executor, state=state, idle=idle,
                                    book=book if use_approval else None, approvals=approvals, decide=decide if use_approval else None)
    metrics, cache = app_uc.Metrics(), app_uc.StatusCache()
    app_uc.wire(bus, metrics=metrics, cache=cache, idle=idle)
    status = app_uc.Status(state=state, cache=cache, metrics=metrics, pending=book.pending_count, tunnel=tunnel,
                           audit=audit, audit_head=lambda: audit.head_hash, executor=executor, idle=idle, clock=clock,
                           window_h=cfg.audit.security_window_h)
    facade = app_uc.BridgeFacade(cfg=cfg, execute=execute, state=state, status=status, idle=idle)

    def _ingress_on() -> bool:
        return bool(store.read_state().get("enabled"))

    drift = app_uc.CheckDrift(detect=lambda: drift_mod.detect_drift(cfg, sd, ingress_enabled=_ingress_on()), clock=clock, bus=bus)
    apply_cfg = app_uc.ConfigApply(apply=lambda dry: drift_mod.apply(cfg, sd, ingress_enabled=_ingress_on(), dry_run=dry))
    aliases = app_uc.AliasAdmin(store=store, ssh=executor, validate=validate_semantics)
    serve_uc = app_uc.Serve(
        cfg=cfg, state=state, set_state=bridge, drift=drift, idle=idle, start_tunnel=tunnel.start,
        stop_tunnel=tunnel.stop, disable_ingress=lambda: tunnel.disable_ingress(host), oauth_gc=oauth.gc if oauth else None)

    extra: list[Callable[[], Awaitable[Sequence[tuple[str, str, str]]]]] = []
    if cfg.tunnel.provider == "cloudflare":
        cred = _under(cfg.tunnel.credentials_file or "tunnel-credentials.json", sd)
        extra.append(lambda: _tunnel_checks(cfg, tunnel, cred))
    extra.append(root_doctor_probe(cfg, sd))
    extra.append(lambda: _hostkey_probe(cfg))
    return App(cfg, store, clock, bus, audit, executor, executor, tunnel, verifier, channels, state, bridge, panic, status,
               drift, apply_cfg, aliases, app_uc.TunnelAdmin(cfg=cfg, tunnel=tunnel), facade, serve_uc, cli, decide, oauth, totp,
               ostore, idle, book, extra, {})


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


async def _hostkey_probe(cfg: Config) -> Sequence[tuple[str, str, str]]:
    from csb.adapters.host_probe import SystemHostProbe
    try:
        bad = SystemHostProbe(owner=cfg.executor.owner or None, ssh_bin=cfg.ssh.ssh_bin).hostkey_warnings(sorted(cfg.aliases))
    except OSError:  # run as a user who cannot read the owner's ~/.ssh: nothing to say
        return [("ssh_hostkey_policy", "ok", "skipped (owner's ssh config not readable by this user)")]
    if not bad:
        return [("ssh_hostkey_policy", "ok", "host-key checking not disabled")]
    return [("ssh_hostkey_policy", "warn", "; ".join(bad) + " -- the owner's ssh config is authoritative (the executor adds no host-key options); "
             "host-key checking is disabled for these aliases, so the connection is open to man-in-the-middle")]


def root_doctor_probe(cfg: Config, state_dir: Path) -> Callable[[], Awaitable[Sequence[tuple[str, str, str]]]]:
    """H3/H7/H11 root checks merged into doctor; non-root => skipped (reported ok/skipped)."""
    async def probe() -> Sequence[tuple[str, str, str]]:
        names = ("mnt_writable", "unit_inaccessible_paths", "unit_exposure")
        if os.geteuid() != 0:
            return [(n, "ok", "skipped (needs root)") for n in names]
        user = cfg.server.service_user
        unit = Path(service_unit_dir(user)) / f"{SERVICE_NAME}.service"
        text = unit.read_text(encoding="utf-8") if unit.is_file() else None
        res = [await root_checks.check_mnt_writable(run_argv, user, hidden=text is not None and root_checks.unit_hides_mnt(text))]
        res.append(root_checks.check_unit_text(text) if text is not None else root_checks.skipped("unit_inaccessible_paths"))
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
    """Daemon-side admin ops (peer uid already enforced by the control socket: service user, root, executor owner).
    `on` does NOT turn the executor ON (that is owner/root authority done by the CLI first); it refuses while the executor is OFF."""
    async def on(a: dict[str, Any], uid: int) -> Any:
        return asdict(await app.bridge.enable(actor=f"uid:{uid}", clear_panic=bool(a.get("clear_panic"))))

    async def off(a: dict[str, Any], uid: int) -> Any:
        return asdict(await app.bridge.disable(actor=f"uid:{uid}", reason="off"))

    async def panic(a: dict[str, Any], uid: int) -> Any:
        return asdict(await app.panic.trigger(actor=f"uid:{uid}", keep_tunnel_credential=bool(a.get("keep_tunnel_credential"))))

    async def status(a: dict[str, Any], uid: int) -> Any:
        return await status_dict(app)

    ops: Ops = {"on": on, "off": off, "panic": panic, "status": status, **oauth_ops(app)}
    if app.cli_channel is not None:
        ops.update(approval_ops(app.cli_channel))
    else:
        from csb.errors import ApprovalNotFoundError

        async def none_pending(a: dict[str, Any], uid: int) -> Any:
            return []

        async def no_cli(a: dict[str, Any], uid: int) -> Any:
            raise ApprovalNotFoundError("approval.mode is 'none': no approvals exist")

        ops.update({"pending": none_pending, "approve": no_cli, "deny": no_cli})
    return ops


async def status_dict(app: App) -> dict[str, Any]:
    """StatusReport + the dashboard keys the UI renders (docs/HD-U-PHASE2.md)."""
    now = app.clock.now()
    r = (await app.status.get()).as_dict()
    d: dict[str, Any] = {**r, "server": "running", "uptime_s": int(time.monotonic() - app.started_at),
                         "approval_mode": app.cfg.approval.mode}
    if r.get("idle"):
        d["idle_elapsed_s"] = int(float(r["idle"]["elapsed_min"]) * 60)
        d["idle_limit_s"] = int(r["idle"]["limit_min"]) * 60
    lc = r.get("last_call")
    if lc:
        d["last_call"] = {**lc, "ts": lc.get("ts") or lc.get("at")}
    t = dict(r.get("tunnel") or {})
    if t:
        cred = _under(app.cfg.tunnel.credentials_file or "tunnel-credentials.json", app.store.state_dir())
        t.update(hostname=app.cfg.tunnel.hostname, version=t.get("cloudflared_version"), min_version=app.cfg.tunnel.min_version,
                 connector_up=bool(t.get("connections")))
        if app.cfg.tunnel.provider == "cloudflare":
            t["credential"] = "present" if cred.exists() else "absent"
        d["tunnel"] = t
    au: dict[str, Any] = {"provider": app.cfg.auth.provider}
    if app.totp is not None:
        with contextlib.suppress(CsbError):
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
    if app.book is not None:
        d["pending_approvals"] = [{"id": e.approval.approval_id, "alias": e.approval.alias,
                                   "expires_at": _iso(e.approval.expires_at), "argv": list(e.approval.argv)} for e in app.book.pending()]
    sec = r.get("security")
    if sec:
        d["security"] = {**sec, "window": f"{sec['window_h']}h", "events": sec["counts"]}
    return d


def _iso(d: datetime | None) -> str | None:
    return d.isoformat() if d else None


def oauth_ops(app: App) -> Ops:
    """Builtin OAuth admin ops (JSON-safe). Executed in the server process so the service user owns the TOTP secret/db."""
    def svc() -> OAuthService:
        return oauth_of(app)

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

    return {"sessions": sessions, "clients": clients, "revoke_stale": revoke_stale, "revoke": revoke, "unlock": unlock,
            "totp_enroll": totp_enroll, "totp_reset": totp_reset, "totp_confirm": totp_confirm, "totp_show_uri": totp_show_uri}


_LOCAL_OAUTH = frozenset({"sessions", "clients", "revoke_stale", "revoke", "unlock"})  # sqlite is multi-process safe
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


def _raise_reply(reply: dict[str, Any]) -> Any:
    if reply.get("ok"):
        return reply.get("data")
    err = reply.get("error") or {}
    raise _ERRORS.get(str(err.get("code")), CsbError)(str(err.get("message", "")))


async def daemon_request(cfg: Config, store: ConfigStore, op: str, args: dict[str, Any] | None = None) -> Any:
    """CLI -> running daemon over its control socket WITHOUT building an App (used by `csb on|off|panic|status` as root/owner).
    Daemon not running => CsbError with the hint (no local fallback: the daemon owns the tunnel and the grants)."""
    path = control_socket_path(cfg)
    try:
        reply = await control_request(path, op, args)
    except (OSError, TimeoutError, ValueError):
        raise CsbError(f"daemon not reachable at {path}: start it (`csb service status`) and retry") from None
    return _raise_reply(reply)


async def run_op(app: App, op: str, args: dict[str, Any] | None = None) -> Any:
    """CLI helper: control socket first; status and builtin-OAuth admin ops fall back to the local use case when no server runs."""
    path = control_socket_path(app.cfg)
    try:
        reply = await control_request(path, op, args)
    except (OSError, TimeoutError, ValueError):
        local = control_ops(app)
        ok = op == "status" or (app.oauth is not None and op in _LOCAL_OAUTH | _LOCAL_TOTP)
        if not ok:
            raise CsbError("server not running; start `csb serve`") from None
        if op in _LOCAL_TOTP and not _local_totp_allowed(app):
            raise ConfigError("server not running: TOTP enrolment needs the server (secret must be owned by the service user) or root") from None
        try:
            return await local[op](dict(args or {}), os.getuid())
        finally:
            if app.oauth is not None and op in _LOCAL_OAUTH | _LOCAL_TOTP:
                _chown_store(app)
    return _raise_reply(reply)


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
        assert app.totp is not None
        return app.totp.enrolled(), app.totp.confirmed()

    def totp_problems() -> list[str]:
        p = _under(b.totp_secret_file, app.store.state_dir())
        if app.totp is None:
            return [f"TOTP not enrolled (run `csb auth totp enroll`): {p}"]
        enrolled, confirmed = totp_state()
        if not enrolled:
            return [f"TOTP not enrolled (run `csb auth totp enroll`): {p}"]
        out = mode_owner(p, "totp secret")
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
    """`csb serve [--start-enabled]`. Refuses to start on drift; stays locked after panic. Control socket peers: self, root, executor owner."""
    app = build(config_path, state_dir=state_dir)
    cfg = app.cfg
    app.loop_ref["loop"] = asyncio.get_running_loop()
    asgi = build_asgi(app)
    srv = McpServer(asgi, cfg.server)
    uids = set(allowed_uids) if allowed_uids is not None else {os.getuid(), 0, *([u] if (u := owner_uid(cfg)) is not None else [])}
    ctl = ControlSocketServer(control_socket_path(cfg), control_ops(app), allowed_uids=uids, shared=True)
    await ctl.start()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError, RuntimeError):
            loop.add_signal_handler(sig, srv.stop)
    try:
        await app.serve_uc.run(srv.serve, srv.stop, start_enabled=start_enabled)
    finally:
        await ctl.stop()


def build_setup(opts: Any, prompter: Any, config_path: Path, on_event: Callable[[Any], None] | None = None) -> Any:
    """Wire the `csb setup` runner (Amendment 10/13): real adapters, ports only inside application/setup. Lazy imports: root-only command.
    The adapter/step constructor signatures are WP-D's (docs/contract-requests/SM-B.md lists what composition passes)."""
    from csb.adapters.daemon_control import SocketDaemonControl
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
    from csb.adapters.daemon_control import run_as_user, service_state_dir
    from csb.adapters.legacy_cleaner import SystemLegacyCleaner, SystemLegacyFiles, owner_ssh_run
    from csb.application.migrate_legacy import MigrateLegacy
    from csb.config.loader import read_config_pointer

    probe = SystemHostProbe(owner=opts.owner, service_user=opts.service_user)
    prov = SystemHostProvisioner()
    daemon = SocketDaemonControl(config_path)
    executor = build_executor_at(config_path)
    host = SystemSetupHost(config_path, probe=probe, daemon=daemon, executor=executor, ssh=executor, owner=opts.owner)

    def _service_home() -> Path | None:
        try:
            return service_state_dir(opts.service_user).parents[2]
        except KeyError:
            return None

    def _pointer() -> Path | None:
        try:
            return read_config_pointer()
        except CsbError:
            return None

    async def _revoke_all() -> int:
        """Migration revoke with the daemon STOPPED: open oauth.db as the service user (never root-owned files), count via shared memory."""
        try:
            db = service_state_dir(opts.service_user) / "oauth.db"
        except KeyError:
            return 0
        if not db.exists():
            return 0
        import mmap
        import struct
        shared = mmap.mmap(-1, 8)

        def _child() -> None:
            n = asyncio.run(SqliteOAuthStore(db).revoke_all("migration", clock.now()))
            shared[:8] = struct.pack("<q", n)

        await asyncio.to_thread(run_as_user, opts.service_user, _child)
        return int(struct.unpack("<q", shared[:8])[0])

    cleaner = SystemLegacyCleaner(ssh_for=owner_ssh_run, clock=clock,
                                  roots=tuple(r for r in (_service_home(), Path("/etc/csb")) if r is not None))
    files = SystemLegacyFiles(pointer=_pointer(), service_home=_service_home, pointer_file=Path(SYSTEM_CONFIG_POINTER))
    migrate = MigrateLegacy(host=host, cleaner=cleaner, prov=prov, files=files, bus=bus, clock=clock, prompter=prompter,
                            stop_services=daemon.stop, revoke_all=_revoke_all)
    steps = default_steps(probe, prov, daemon, prompter, opts, host=host, migrate=migrate, rerun_command="sudo csb setup")
    return SetupRunner(steps, prompter, bus, clock)
