"""Frozen ports (Protocols) + value types crossing them. No logic. Domain/application depend ONLY on this."""
from __future__ import annotations

from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Literal, Protocol, runtime_checkable

from csb.events import Event


# ---------- value types ----------
@dataclass(frozen=True, slots=True)
class SshRequest:
    alias: str
    argv: tuple[str, ...]
    timeout_s: int
    max_output_bytes: int


@dataclass(frozen=True, slots=True)
class SshResult:
    exit_status: int
    stdout: str
    stderr: str
    truncated: bool
    duration_ms: int


@dataclass(frozen=True, slots=True)
class ApprovalRequest:
    approval_id: str
    request_hash: str  # sha256(alias \0 argv joined by \0 \0 request_id)
    request_id: str
    alias: str
    argv: tuple[str, ...]
    expires_at: datetime


ApprovalVerdict = Literal["granted", "denied", "expired", "unavailable"]


@dataclass(frozen=True, slots=True)
class ApprovalDecision:
    approval_id: str
    request_hash: str
    verdict: ApprovalVerdict
    channel: str
    approver: str


@dataclass(frozen=True, slots=True)
class AccessClaims:
    email: str
    subject: str
    audience: tuple[str, ...]
    issuer: str
    expires_at: datetime


@dataclass(frozen=True, slots=True)
class TunnelStatus:
    cloudflared_version: str | None
    process_running: bool
    ingress_active: bool  # hostname currently routed to local port
    connections: int


@dataclass(frozen=True, slots=True)
class ProcessStatus:
    name: str
    running: bool
    pid: int | None


@dataclass(frozen=True, slots=True)
class AuditRecord:
    seq: int
    ts: datetime
    event_type: str
    payload: Mapping[str, Any]  # already redacted
    prev_hash: str
    hash: str  # sha256(prev_hash || canonical_json(seq, ts, event_type, payload))


@dataclass(frozen=True, slots=True)
class AuditVerifyReport:
    ok: bool
    records: int
    first_bad_seq: int | None


@dataclass(frozen=True, slots=True)
class Notification:
    title: str
    body: str
    approval_id: str | None = None
    priority: Literal["low", "default", "high"] = "high"


# ---------- ports ----------
@dataclass(frozen=True, slots=True)
class SshHostConfig:
    """Effective ssh settings of an alias (as `ssh -G` reports them)."""
    hostname: str
    user: str | None
    port: int
    proxy_jump: str | None
    identity_files: tuple[str, ...]


@runtime_checkable
class Clock(Protocol):
    def now(self) -> datetime: ...  # tz-aware UTC
    def monotonic(self) -> float: ...
    async def sleep(self, seconds: float) -> None: ...


@runtime_checkable
class SshExecutor(Protocol):
    async def run(self, req: SshRequest) -> SshResult:
        """argv only, never via local shell. Raises SshError/SshTimeoutError/HostKeyMismatchError/OutputTooLargeError(never; truncates)."""
        ...

    async def probe(self, alias: str) -> SshResult:
        """Run the fixed harmless probe (doctor/alias test): remote command `csb-gate v1` (gate wire v1, zero args => `csb-gate ok 1`).
        Wire v1 (authoritative): `csb-gate v1 <hex(arg)>...`; every arg non-empty and NUL-free (empty args are rejected with SshError)."""
        ...

    async def scan_host_key(self, alias: str) -> tuple[str, str]:
        """Return (known_hosts_line, sha256 fingerprint) for confirmation; does not pin."""
        ...


@runtime_checkable
class ApprovalChannel(Protocol):
    name: str  # plugin id: "elicitation" | "cli" | "ntfy" | "telegram" | "webhook" (registry in composition)

    async def request(self, req: ApprovalRequest) -> ApprovalDecision:
        """The use case MUST await this inside the tool-call task (or a task created from it): the elicitation channel
        finds the MCP session through a ContextVar, which only propagates to that task and its children.
        Resolve when decided, or return verdict=expired at req.expires_at, or 'unavailable' if channel cannot ask (e.g. client lacks elicitation)."""
        ...

    async def cancel(self, approval_id: str) -> None: ...


@runtime_checkable
class AuditSink(Protocol):
    async def append(self, event_type: str, payload: Mapping[str, Any]) -> AuditRecord: ...
    async def verify(self) -> AuditVerifyReport: ...
    def tail(self, n: int) -> Sequence[AuditRecord]: ...


@runtime_checkable
class TunnelController(Protocol):
    """Adapters: cloudflared (first), none (bring-your-own proxy). Extension: ngrok, tailscale_funnel.
    Selected by config.tunnel.provider via composition registry."""
    provider: str
    async def status(self) -> TunnelStatus: ...
    async def start(self) -> None: ...  # run cloudflared with generated ingress
    async def stop(self) -> None: ...
    async def disable_ingress(self, hostname: str) -> None: ...  # stop routing hostname (kill switch)
    async def enable_ingress(self, hostname: str) -> None: ...
    async def setup(self, tunnel_name: str, hostname: str, local_port: int) -> None: ...


@runtime_checkable
class AccessVerifier(Protocol):
    """Adapters: cloudflare_access (team certs), oidc_jwt (issuer/jwks_url/audience/claims). Selected by config.auth.provider."""
    provider: str
    async def verify(self, jwt: str) -> AccessClaims:
        """Validate signature (JWKS, cached/rotated), iss, aud, exp(+leeway<=30s), nbf, email allowlist. Raises InvalidTokenError/AccessDeniedError. Fail closed (JWKS unreachable => deny)."""
        ...


@runtime_checkable
class ConfigStore(Protocol):
    def load(self) -> Any: ...  # returns csb.config.schema.Config (validated; refuses insecure perms)
    def save(self, cfg: Any) -> None: ...  # atomic write, 0600
    def path(self) -> Path: ...
    def state_dir(self) -> Path: ...
    def read_state(self) -> Mapping[str, Any]: ...   # enabled flag, panic lock, etc. (state.json)
    def write_state(self, state: Mapping[str, Any]) -> None: ...


@runtime_checkable
class Notifier(Protocol):
    name: str
    async def notify(self, n: Notification) -> None: ...


@runtime_checkable
class ProcessSupervisor(Protocol):
    """Adapters: systemd_user, launchd, foreground (WSL without systemd / unsupported OS)."""
    def install(self, name: str, unit_text: str) -> Path: ...   # systemd user unit / launchd plist. systemd_user: caller MUST reload afterwards (`systemctl --user daemon-reload`) before start()
    def uninstall(self, name: str) -> None: ...
    async def start(self, name: str) -> None: ...
    async def stop(self, name: str) -> None: ...
    async def status(self, name: str) -> ProcessStatus: ...


Handler = Callable[[Event], Awaitable[None]]


@runtime_checkable
class EventBus(Protocol):
    def subscribe(self, event_type: type[Event], handler: Handler) -> None: ...
    async def publish(self, event: Event) -> None:
        """Deliver to all subscribers; a failing subscriber MUST NOT break others or the publisher (logged), EXCEPT audit subscriber failure on exec path => fail-closed (see STUDY §6)."""
        ...


@runtime_checkable
class CloudflareApi(Protocol):  # optional provider-specific provisioning (tunnel provider=cloudflare only)
    async def ensure_access_app(self, hostname: str, emails: Sequence[str], require_mfa: bool) -> str: ...  # returns aud tag
    async def ensure_mcp_portal(self, hostname: str, redirect_uri: str) -> None: ...
    async def get_aud_and_team(self, hostname: str) -> tuple[str, str]: ...
    async def check_policy(self, hostname: str) -> Mapping[str, Any]: ...


@runtime_checkable
class TargetInstaller(Protocol):
    """Installs csb-gate + gate.conf + authorized_keys via the USER'S existing access.
    Confirmation: the adapter is constructed with `confirm: Callable[[str], Awaitable[bool]]`; install/uninstall call it with the
    plan text and raise UserAbortError unless it returns True (no default-yes). `plan()` is the side-effect-free dry-run text.
    gate.conf is ALWAYS written on install (the gate is fail-closed: missing gate.conf => refuse)."""
    def plan(self, alias: str, gate_script: str, authorized_line: str, gate_conf: str, *, via_user_ssh: str) -> str: ...
    async def install(self, alias: str, gate_script: str, authorized_line: str, gate_conf: str, *, via_user_ssh: str) -> None: ...
    async def uninstall(self, alias: str, *, via_user_ssh: str) -> None: ...
    async def status(self, alias: str, *, via_user_ssh: str) -> Mapping[str, Any]:
        """Always contains {"installed": bool} (key block AND gate present); adapters may add more keys."""
        ...


@runtime_checkable
class ToolFacade(Protocol):
    """Port between the MCP server adapter and the application layer (implemented by application, consumed by adapters/mcp_server.py).
    `caller` = verified AccessClaims. Result contract (all tools): the mapping is serialised as ONE JSON text content.
    Errors: raise CsbError; the server renders isError with text "<code>: <msg>" (code from errors.py).
    `execute` result: {stdout, stderr, exit_status, truncated, duration_ms} and, when approval was required and granted, `approval_id`.
    When the use case must keep waiting past mcp_wait_s it returns {"status": "pending", "approval_id": ...} for `poll`."""
    async def execute(self, *, tool: Literal["ssh_read", "ssh_exec"], alias: str,
                      argv: tuple[str, ...], reason: str | None, caller: AccessClaims) -> Mapping[str, Any]: ...
    async def poll(self, *, approval_id: str, caller: AccessClaims) -> Mapping[str, Any]: ...
    async def list_aliases(self, *, caller: AccessClaims) -> Sequence[Mapping[str, Any]]: ...
    async def status(self, *, caller: AccessClaims) -> Mapping[str, Any]: ...


@runtime_checkable
class SshConfigResolver(Protocol):
    """Resolves the user's effective ssh config for an alias (adapter: `ssh -G <alias>`, argv, no shell, timeout).
    Raises SshError if ssh cannot resolve (binary missing => callers may fall back to an in-process reader, with a warning)."""
    async def resolve(self, alias: str) -> SshHostConfig: ...


@runtime_checkable
class ServiceUserManager(Protocol):
    """Dedicated unprivileged service user. `create` needs privileges (Linux: `sudo -n useradd --system --create-home
    --shell /usr/sbin/nologin`; macOS: dscl/sysadminctl). The adapter is constructed with `confirm(plan)->bool`; `create`
    raises UserAbortError unless it returns True (no default-yes). Callers degrade to same-user mode (loud warning) if declined/unavailable."""
    def exists(self, name: str) -> bool: ...
    def plan_create(self, name: str) -> str: ...  # side-effect-free text of what create() would run
    async def create(self, name: str) -> None: ...
