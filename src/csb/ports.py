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
    reason: str | None = None  # A9: shown by the approval channel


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


# ---------- ports ----------
@runtime_checkable
class Clock(Protocol):
    def now(self) -> datetime: ...  # tz-aware UTC
    def monotonic(self) -> float: ...
    async def sleep(self, seconds: float) -> None: ...


@runtime_checkable
class SshExecutor(Protocol):
    """Amendment 13. Runs `ssh <alias> -- <argv>` through the owner's own ssh access. The daemon-side adapter (ExecutorClient) forwards to the
    privileged executor over a unix socket; the executor-side adapter (SshRunner) spawns ssh. No keys, tickets or agents cross this port."""
    async def run(self, req: SshRequest) -> SshResult:
        """argv only, never via local shell; each arg shell-quoted for the remote shell. Raises BridgeDisabledError (executor OFF), AliasNotAllowedError,
        ExecutorUnavailableError (socket missing/refused/peer rejected), SshError/SshTimeoutError/HostKeyMismatchError. Output beyond max_output_bytes is truncated (truncated=True)."""
        ...

    async def probe(self, alias: str) -> SshResult:
        """Run the fixed harmless probe `true` on the alias (doctor / setup alias test); same errors as run."""
        ...


@runtime_checkable
class ApprovalChannel(Protocol):
    name: str  # plugin id: "cli" (only channel after Amendment 13)

    async def request(self, req: ApprovalRequest) -> ApprovalDecision:
        """The use case MUST await this inside the tool-call task.
        Resolve when decided, or return verdict=expired at req.expires_at, or 'unavailable' if channel cannot ask (e.g. client lacks elicitation)."""
        ...

    async def cancel(self, approval_id: str) -> None: ...


@runtime_checkable
class AuditSink(Protocol):
    async def append(self, event_type: str, payload: Mapping[str, Any]) -> AuditRecord: ...
    async def verify(self) -> AuditVerifyReport: ...
    def tail(self, n: int) -> Sequence[AuditRecord]: ...
    def segments(self) -> Sequence[Mapping[str, Any]]:
        """H7: [{"path": str, "append_only": bool | None (None = unknown/unsupported fs), "active": bool}] oldest first; read-only probe (lsattr-equivalent via ioctl FS_IOC_GETFLAGS, no subprocess)."""
        ...
    def recent(self, event_types: Sequence[str], since: datetime) -> Sequence[AuditRecord]:
        """H6: records of the given event types at/after `since` across segments (newest last)."""
        ...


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
class ToolFacade(Protocol):
    """Port between the MCP server adapter and the application layer (implemented by application, consumed by adapters/mcp_server.py).
    `caller` = verified AccessClaims. Result contract (all tools): the mapping is serialised as ONE JSON text content.
    Errors: raise CsbError; the server renders isError with text "<code>: <msg>" (code from errors.py).
    `execute` result: {stdout, stderr, exit_status, truncated, duration_ms} and, when approval was required and granted, `approval_id`.
    Approval only happens when approval.mode != "none" (default "none": run immediately). When the use case must keep waiting past
    mcp_wait_s it returns {"status": "pending", "approval_id": ...} for `poll`."""
    async def execute(self, *, tool: Literal["ssh_read", "ssh_exec"], alias: str,
                      argv: tuple[str, ...], reason: str | None, caller: AccessClaims) -> Mapping[str, Any]: ...
    async def poll(self, *, approval_id: str, caller: AccessClaims) -> Mapping[str, Any]: ...
    async def list_aliases(self, *, caller: AccessClaims) -> Sequence[Mapping[str, Any]]: ...
    async def status(self, *, caller: AccessClaims) -> Mapping[str, Any]: ...


@runtime_checkable
class ServiceUserManager(Protocol):
    """Dedicated unprivileged service user. `create` needs privileges (Linux: `sudo -n useradd --system --create-home
    --shell /usr/sbin/nologin`; macOS: dscl/sysadminctl). The adapter is constructed with `confirm(plan)->bool`; `create`
    raises UserAbortError unless it returns True (no default-yes). Callers degrade to same-user mode (loud warning) if declined/unavailable."""
    def exists(self, name: str) -> bool: ...
    def plan_create(self, name: str) -> str: ...  # side-effect-free text of what create() would run
    async def create(self, name: str) -> None: ...


# ================= Amendment 3: builtin OAuth authorization server =================
# Value types are persisted by OAuthStore. Secrets (codes, tokens) cross these types ONLY as sha256 hex digests ("*_hash").
ClientKind = Literal["dcr", "cimd"]
TokenKind = Literal["access", "refresh"]
TokenStatus = Literal["active", "used", "revoked"]
RevokeReason = Literal["cli", "reuse", "panic", "off", "idle", "totp_reset", "expired", "client_deleted", "migration"]


@dataclass(frozen=True, slots=True)
class OAuthClient:
    client_id: str  # dcr: random; cimd: the https metadata URL
    client_name: str
    redirect_uris: tuple[str, ...]  # each already allowlisted
    kind: ClientKind
    registered_at: datetime
    last_used_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class AuthTxn:
    """A pending /authorize request awaiting the owner's TOTP. Server-side; the browser only holds `txn_id` + `csrf`."""
    txn_id: str  # >=256-bit random, URL-safe; the only handle in the login URL
    csrf: str  # >=128-bit random, hidden form field, constant-time compared
    client_id: str
    redirect_uri: str
    redirect_uri_provided_explicitly: bool
    code_challenge: str  # PKCE S256 only
    scopes: tuple[str, ...]
    state: str | None
    resource: str  # canonical resource URL (audience)
    created_at: datetime
    expires_at: datetime
    remote_addr: str | None = None  # Amendment 11: requester IP (H7-resolved) captured at begin_authorization


@dataclass(frozen=True, slots=True)
class AuthCode:
    code_hash: str
    grant_id: str
    client_id: str
    redirect_uri: str
    redirect_uri_provided_explicitly: bool
    code_challenge: str
    scopes: tuple[str, ...]
    resource: str
    expires_at: datetime  # created + auth_code_ttl_s
    used: bool = False


@dataclass(frozen=True, slots=True)
class CodeTake:
    """Result of the atomic single-use consume. code=None => unknown. reused=True => it was already consumed (caller revokes the grant)."""
    code: AuthCode | None
    reused: bool


@dataclass(frozen=True, slots=True)
class Grant:
    """Session family: one authorization of one client by the owner. Refresh rotation stays inside the family."""
    grant_id: str
    client_id: str
    subject: str  # always "owner"
    scopes: tuple[str, ...]
    resource: str
    created_at: datetime
    expires_at: datetime  # created + session_max_age_days (absolute)
    last_used_at: datetime | None = None
    revoked_at: datetime | None = None
    revoke_reason: RevokeReason | None = None


@dataclass(frozen=True, slots=True)
class TokenRecord:
    token_hash: str  # sha256 hex of the opaque token
    kind: TokenKind
    grant_id: str
    expires_at: datetime
    status: TokenStatus = "active"
    used_at: datetime | None = None  # refresh: rotated at


RotateOutcome = Literal["ok", "unknown", "expired", "revoked", "reuse", "reuse_in_grace"]


@dataclass(frozen=True, slots=True)
class RotateResult:
    outcome: RotateOutcome  # "reuse" => store already revoked the whole grant; "reuse_in_grace" => rejected, nothing revoked
    grant: Grant | None


@dataclass(frozen=True, slots=True)
class AccessLookup:
    token: TokenRecord
    grant: Grant


@dataclass(frozen=True, slots=True)
class LockoutState:
    key: str  # "global" | "client:<client_id>"
    failures: tuple[datetime, ...] = ()  # failure timestamps inside the window
    level: int = 0  # consecutive lockouts
    locked_until: datetime | None = None


@dataclass(frozen=True, slots=True)
class SessionView:
    """What `csb sessions` lists (no secrets)."""
    grant: Grant
    client_name: str
    client_kind: ClientKind


@dataclass(frozen=True, slots=True)
class TotpEnrolment:
    """Returned ONCE by enrol/reset. Never persisted, never logged."""
    secret_b32: str
    otpauth_uri: str


@dataclass(frozen=True, slots=True)
class ClientMetadataDoc:
    client_id: str
    client_name: str
    redirect_uris: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ClientRegistrationRequest:
    client_name: str
    redirect_uris: tuple[str, ...]
    token_endpoint_auth_method: str  # as requested; the server ALWAYS registers a public client (auth method "none", PKCE mandatory)
    grant_types: tuple[str, ...]
    scope: str | None


LoginStatus = Literal["redirect", "invalid_code", "locked", "expired", "bad_csrf"]


@dataclass(frozen=True, slots=True)
class LoginResult:
    status: LoginStatus
    redirect_url: str | None = None  # status=redirect: redirect_uri?code=..&state=..&iss=..
    retry_after_s: int | None = None  # status=locked


@dataclass(frozen=True, slots=True)
class IssuedTokens:
    access_token: str  # plaintext, returned to the client once
    refresh_token: str
    expires_in: int
    scope: str


@runtime_checkable
class OAuthStore(Protocol):
    """Persistence for the builtin authorization server. Adapters: sqlite (real, 0600, WAL, cross-process safe), in-memory fake.
    Compound operations marked ATOMIC MUST be a single transaction (fake and real share one contract suite). All hashes are sha256 hex.
    Unreadable/corrupt store => raise OAuthStoreError (callers fail closed)."""
    # clients
    async def put_client(self, client: OAuthClient) -> None: ...
    async def get_client(self, client_id: str) -> OAuthClient | None: ...
    async def list_clients(self) -> Sequence[OAuthClient]: ...
    async def delete_client(self, client_id: str) -> bool: ...  # does NOT revoke grants (use case revokes first)
    async def record_registration(self, at: datetime, window_s: int) -> int: ...  # ATOMIC append + returns count in window (DCR rate limit)
    # login transactions
    async def put_txn(self, txn: AuthTxn) -> None: ...
    async def get_txn(self, txn_id: str, now: datetime) -> AuthTxn | None: ...  # None if absent or expired
    async def update_txn(self, txn: AuthTxn) -> None: ...
    async def delete_txn(self, txn_id: str) -> None: ...
    async def count_txns(self, now: datetime, client_id: str | None = None) -> int: ...  # H9: unexpired pending txns (client_id None = global)
    async def delete_expired_txns(self, now: datetime) -> int: ...  # H9: fast GC, called on every begin_authorization when count >= 80% of the global cap and by gc()
    # codes
    async def put_code(self, code: AuthCode) -> None: ...
    async def take_code(self, code_hash: str, now: datetime) -> CodeTake: ...  # ATOMIC single-use; expired => code=None
    async def peek_code(self, code_hash: str, now: datetime) -> AuthCode | None: ...  # read-only, never consumes; None if unknown/used/expired
    # grants & tokens
    async def put_grant(self, grant: Grant) -> None: ...
    async def get_grant(self, grant_id: str) -> Grant | None: ...
    async def list_grants(self, *, active_only: bool, now: datetime) -> Sequence[Grant]: ...
    async def put_token(self, token: TokenRecord) -> None: ...
    async def lookup_access(self, token_hash: str, now: datetime) -> AccessLookup | None:
        """None unless token is access/active/unexpired AND grant not revoked/expired. Also touches grant.last_used_at."""
        ...
    async def rotate_refresh(self, presented_hash: str, new_access: TokenRecord, new_refresh: TokenRecord,
                             now: datetime, grace_s: int) -> RotateResult:
        """ATOMIC. active+valid => mark presented `used`, insert both new tokens, outcome ok. Already `used` => outcome reuse (grant + ALL its
        tokens revoked, reason "reuse") unless used_at within grace_s => reuse_in_grace. Decision logic = domain.token_lifecycle.refresh_decision."""
        ...
    async def revoke_grant(self, grant_id: str, reason: RevokeReason, now: datetime) -> bool: ...  # grant + all tokens
    async def revoke_client(self, client_id: str, reason: RevokeReason, now: datetime) -> int: ...  # returns #grants revoked
    async def revoke_all(self, reason: RevokeReason, now: datetime) -> int: ...
    # throttling / replay
    async def get_lockout(self, key: str) -> LockoutState: ...
    async def put_lockout(self, state: LockoutState) -> None: ...
    async def clear_lockouts(self) -> None: ...
    async def claim_totp_step(self, step: int) -> bool: ...  # ATOMIC compare-and-set: True iff step > last claimed step (replay protection)
    async def gc(self, now: datetime, client_idle_days: int) -> int: ...  # expired txns/codes/tokens/grants, idle DCR clients


@runtime_checkable
class TotpVerifier(Protocol):
    """RFC 6238 (HMAC-SHA1, 30 s, 6 digits). Owns the secret file (0600, service-user owned). Pure/sync; replay state lives in OAuthStore.claim_totp_step."""
    def enrolled(self) -> bool: ...
    def confirmed(self) -> bool: ...  # first code verified after enrol; until then `show_enrolment` works
    def enrol(self, *, label: str, account: str) -> TotpEnrolment:
        """Generate a fresh 160-bit secret, persist atomically 0600 (unconfirmed) together with `label`/`account` (stored in the secret file). Replaces any existing secret."""
        ...
    def show_enrolment(self) -> TotpEnrolment:
        """Only while unconfirmed; afterwards raises ConfigError (use reset). Raises TotpNotEnrolledError if none. Rebuilds the otpauth URI from the label/account stored at enrol() time (no parameters)."""
        ...
    def mark_confirmed(self) -> None: ...
    def match(self, code: str, at: datetime, window: int) -> int | None:
        """Constant-time. Returns the matched time step (unix//30) or None. `code` must be exactly 6 ASCII digits (else None). Raises TotpNotEnrolledError."""
        ...


@runtime_checkable
class ClientMetadataFetcher(Protocol):
    """CIMD fetch. Adapter: https GET, no redirects, 5 s timeout, <=5 KB, application/json, response client_id MUST equal the URL.
    Only ever called for URLs in auth.builtin.allowed_client_metadata_urls (no SSRF). Failure => ClientRegistrationError."""
    async def fetch(self, url: str) -> ClientMetadataDoc: ...


@runtime_checkable
class OAuthService(Protocol):
    """Application facade (use cases register_client/begin_authorization/login/exchange/refresh/verify/revoke/...). Consumed by the
    SDK-provider adapter, the login-page adapter, the builtin AccessVerifier, control ops and the CLI. Publishes events (events.py).
    Errors: ClientRegistrationError, LoginLockedError, SessionNotFoundError, TotpNotEnrolledError, OAuthStoreError, AccessDeniedError."""
    def canonical_resource(self) -> str: ...  # https://<tunnel.hostname><server.path>
    def issuer(self) -> str: ...  # https://<tunnel.hostname>
    # clients
    async def register_client(self, req: ClientRegistrationRequest) -> OAuthClient: ...  # DCR (always a public client): allowlist, cap, rate; publishes OAuthClientRegistered
    async def resolve_client(self, client_id: str) -> OAuthClient | None: ...  # stored client, or CIMD (allowlisted URL only; registers+publishes on first sight)
    # authorize
    async def begin_authorization(self, *, client: OAuthClient, redirect_uri: str, explicit: bool, code_challenge: str,
                                  scopes: Sequence[str], state: str | None, resource: str | None,
                                  remote_addr: str | None = None) -> AuthTxn:
        """Validates redirect_uri allowlist + resource == canonical_resource (absent => canonical). Raises ClientRegistrationError on violation."""
        ...
    async def get_login(self, txn_id: str) -> AuthTxn | None: ...  # for rendering (None => expired/unknown)
    async def submit_login(self, *, txn_id: str, csrf: str, code: str, remote_addr: str | None) -> LoginResult:
        """Order: txn exists -> csrf (const-time) -> lockout check (global + client) -> TOTP match -> claim_totp_step (replay) -> mint AuthCode (TOTP alone authorizes; no CLI consent).
        Failures record lockout + publish LoginFailed/LoginLockedOut. Never reveals which check failed beyond LoginStatus."""
        ...
    async def gc(self) -> int: ...  # expired txns/codes/tokens/grants, idle DCR clients
    # token endpoint
    async def load_code(self, client_id: str, code: str) -> AuthCode | None: ...  # read-only peek (SDK flow = load, PKCE check, then exchange); only exchange_code consumes
    async def exchange_code(self, client_id: str, code: str) -> IssuedTokens: ...  # take_code; reuse => revoke grant + TokenReuseDetected + invalid_grant
    async def refresh(self, client_id: str, refresh_token: str, scopes: Sequence[str]) -> IssuedTokens: ...  # rotation + reuse detection
    async def revoke_token(self, token: str) -> None: ...  # RFC 7009; unknown => no-op
    # resource server
    async def verify_access(self, token: str) -> AccessClaims: ...  # store lookup EVERY request; audience==canonical_resource; InvalidTokenError otherwise
    # admin (CLI via control socket, or direct store when server down)
    async def list_sessions(self) -> Sequence[SessionView]: ...
    async def revoke(self, target: str, *, actor: str) -> int: ...  # "all" | client_id | grant_id | unique prefix; SessionNotFoundError; publishes SessionRevoked
    async def revoke_all(self, reason: RevokeReason, *, actor: str) -> int: ...  # panic / off / totp_reset
    async def totp_enrol(self, *, reset: bool, actor: str) -> TotpEnrolment: ...  # reset=True => also revoke_all("totp_reset") + clear lockouts
    async def totp_confirm(self, code: str) -> bool: ...
    async def unlock(self) -> None: ...  # clear lockouts (`csb auth unlock`)


# ================= Amendment 10: guided setup wizard (`csb setup`) =================
# Signatures only. Resumable by DETECTION (no wizard state file): every step's detect() inspects the real host/config/vault.
SetupStatus = Literal["done", "pending", "blocked"]


@dataclass(frozen=True, slots=True)
class StepState:
    status: SetupStatus
    detail: str = ""  # one short line shown next to the step
    fix_hint: str | None = None  # shown when blocked/failed: the exact command or action


@dataclass(frozen=True, slots=True)
class SetupOptions:
    """Parsed CLI flags. None = ask (interactive) or auto-default/refuse (non-interactive). Never carries a TOTP code."""
    assume_yes: bool = False
    check_only: bool = False
    reconfigure: tuple[str, ...] = ()  # step ids forced to re-run
    aliases: tuple[str, ...] | None = None
    hostname: str | None = None
    tunnel_name: str | None = None
    service_user: str = "csb"
    allow_wsl_automount: bool = False  # the single global change; default No
    first_grant_timeout_s: int = 600  # connector step waits this long for the first authorized grant (0 = do not wait)
    owner: str | None = None  # account whose ~/.ssh the executor uses; None = SUDO_USER or the invoking user
    migrate_only: bool = False  # `csb migrate`: only the legacy cleanup (Amendment 13 §8)


@dataclass(frozen=True, slots=True)
class SetupContext:
    opts: SetupOptions
    config_path: Path
    answers: dict[str, Any]  # non-secret choices made earlier in this run (aliases, hostname, tunnel_id, egress); never secrets


@dataclass(frozen=True, slots=True)
class CloudflaredInfo:
    binary: str | None
    version: str | None
    latest: str | None  # None = unknown/offline
    cert_pem: Path | None  # root's ~/.cloudflared/cert.pem if present (route/create capability)
    zones: tuple[str, ...]  # zones derivable from cert.pem
    tunnels: tuple[tuple[str, str, Path | None], ...]  # (name, id, credentials file or None)


@runtime_checkable
class SetupStep(Protocol):
    """One wizard step. id is stable (used by --reconfigure). `needs` = ids that must be done first.
    detect() is read-only and idempotent; run() is idempotent and applies nothing half-way (raises CsbError, no partial state);
    verify() re-checks after run() (read-only). A failing verify() is reported as a step failure."""
    id: str
    title: str
    needs: tuple[str, ...]
    async def detect(self, ctx: SetupContext) -> StepState: ...
    async def run(self, ctx: SetupContext) -> None: ...
    async def verify(self, ctx: SetupContext) -> StepState: ...


@runtime_checkable
class SetupPrompter(Protocol):
    """All interaction. Every method takes `why` (one line, shown dim) and a default. Non-interactive implementation returns the default
    or raises ConfigError("--<flag> is required") when none; code() raises ConfigError without a TTY."""
    def notice(self, title: str, lines: Sequence[str]) -> None: ...  # Amendment 11: non-blocking info panel (never prompts, never fails)
    def code(self, prompt: str, why: str) -> str: ...  # /dev/tty 6 digits
    def text(self, question: str, why: str, default: str | None) -> str: ...
    def confirm(self, question: str, why: str, default: bool) -> bool: ...
    def checklist(self, question: str, why: str, items: Sequence[tuple[str, str]], preselected: Sequence[str]) -> list[str]: ...
    def show_qr(self, uri: str) -> None: ...
    async def wait_first_grant(self, poll: Callable[[], Awaitable[bool]], timeout_s: int) -> bool: ...  # spinner until a grant exists; Ctrl-C/timeout -> False


@runtime_checkable
class HostProbe(Protocol):
    """Read-only detectors (adapters)."""
    def cloudflared(self) -> CloudflaredInfo: ...
    async def egress_ip(self) -> str | None: ...
    async def ssh_aliases(self) -> Sequence[str]: ...  # concrete Host names from the OWNER's ssh config (SetupOptions.owner; no wildcards)
    def is_wsl(self) -> bool: ...
    def mnt_writable_exposed(self) -> bool: ...


@dataclass(frozen=True, slots=True)
class ConfigState:
    status: Literal["absent", "invalid", "bad_perms", "ok"]
    cfg: Any = None  # set only when status == "ok"
    detail: str = ""


@runtime_checkable
class SetupHost(Protocol):
    """Read-only host/daemon detectors the steps need (adapter: SystemHostProbe). Only `alias_test`, `executor_on` and `legacy_*` act on the world."""
    def is_root(self) -> bool: ...
    def missing_tools(self) -> Sequence[str]: ...  # systemd, ssh, uv/python
    def owner_name(self) -> str: ...  # SetupOptions.owner or SUDO_USER or current; the account whose ssh access the executor uses
    def service_user_exists(self, name: str) -> bool: ...
    def install_ok(self, user: str) -> bool: ...
    def config_state(self, path: Path) -> ConfigState: ...  # ok requires no placeholders, schema_version 2, root-owned, not group/other-writable
    def creds_path(self, user: str, tunnel_name: str) -> Path: ...  # <service user state dir>/tunnel-credentials.json
    def creds_present(self, user: str, tunnel_name: str) -> bool: ...  # exists, 0600, owned by the SERVICE USER (not root)
    def dns_routed(self, hostname: str) -> bool: ...
    def unit_ready(self) -> bool: ...  # daemon unit (hardened, linger) AND executor socket+service units installed/enabled
    def harden_clean(self, *, allow_wsl_automount: bool) -> bool: ...
    def totp_confirmed(self) -> bool: ...
    async def alias_test(self, alias: str) -> bool: ...  # executor probe through the owner's ssh
    async def executor_on(self) -> bool: ...  # executor state file says ON
    async def set_bridge(self, on: bool) -> None: ...  # executor + daemon/tunnel ON/OFF together (connector step)
    async def has_grants(self) -> bool: ...  # some MCP client is already authorized
    async def doctor_failures(self) -> Sequence[str]: ...  # one line per FAIL check
    def legacy_found(self) -> LegacyInventory: ...  # read-only scan (§8 of Amendment 13)


@dataclass(frozen=True, slots=True)
class LegacyInventory:
    """What the old model left behind. Empty on a clean/new host."""
    targets: tuple[str, ...]  # aliases in the old config with target_gate (cleanup via the owner's ssh)
    local_paths: tuple[Path, ...]  # vault dir/files, *.enc, ticket keys, plaintext bridge key, agent sockets, old totp.secret, old tunnel credential locations
    old_config: bool  # schema_version 1 config present


@dataclass(frozen=True, slots=True)
class LegacyReport:
    cleaned_targets: tuple[str, ...]
    skipped_targets: tuple[tuple[str, str], ...]  # (alias, reason): unreachable / non-csb lines would change / backup failed
    removed_paths: tuple[Path, ...]
    totp_reset: bool


@runtime_checkable
class LegacyCleaner(Protocol):
    """Amendment 13 §8. For every old target (via the OWNER's ssh, like `ssh <alias>`): back up authorized_keys, remove ONLY csb blocks, csb-gate and /etc/csb;
    verify every non-csb authorized_keys line is byte-identical before and after (else restore the backup and report skipped). Then delete local artefacts.
    Idempotent. Raises MigrationError only for local failures; per-target failures are reported in LegacyReport."""
    async def clean(self, inv: LegacyInventory, *, owner: str, dry_run: bool) -> LegacyReport: ...


@runtime_checkable
class HostProvisioner(Protocol):
    """Privileged, idempotent host mutations (adapter wraps the existing service install/harden/helpers code; runs as root and
    delegates to the service user with the right ownerships; creates NOTHING under root's HOME)."""
    def ensure_service_user(self, name: str) -> None: ...
    def install_tree(self, user: str) -> Path: ...  # /opt/csb (bin/tools/python a+rX, from the running install)
    def write_pointers(self, config_path: Path, install_root: Path) -> None: ...  # /etc/csb/install.json + config-path (root-owned)
    def write_config(self, user: str, config_path: Path, text: str) -> None: ...  # root:<user> 0640 (root-owned dir /etc/csb; the executor allowlist lives here, never writable by the service user)
    def install_unit(self, user: str) -> None: ...  # hardened daemon unit, linger, enabled, not started
    def install_executor_units(self, owner: str, user: str) -> None: ...  # csb-executor.socket + csb-executor.service (User=<owner>, SocketGroup=<user>), enabled; see Amendment 13 §3
    def harden(self, *, allow_wsl_automount: bool) -> Sequence[str]: ...  # returns actions applied/skipped
    def update_cloudflared(self) -> str: ...  # scripts/update-cloudflared.sh (sha256-verified); returns new version
    def copy_tunnel_credentials(self, src: Path, user: str) -> Path: ...  # into the service user's STATE dir, chown <user> 0600; src untouched; replaces any root-owned copy
    def create_tunnel(self, name: str) -> tuple[str, Path]: ...  # `cloudflared tunnel create` (needs cert.pem); returns (id, credentials)
    def route_dns(self, tunnel: str, hostname: str) -> None: ...  # `cloudflared tunnel route dns` (idempotent: "already exists" = ok)


@runtime_checkable
class DaemonControl(Protocol):
    """The running (service-user) daemon via its control socket."""
    def reachable(self) -> bool: ...
    async def enrol_totp(self) -> str: ...  # returns otpauth URI (seed file written by the service user in its state dir, 0600)
    async def confirm_totp(self, code: str) -> None: ...


# ================= Amendment 13: privileged executor =================
@dataclass(frozen=True, slots=True)
class ExecutorStatus:
    on: bool
    since: datetime | None
    aliases: tuple[str, ...]  # current allowlist as the executor read it from the root-owned config
    inflight: int


@runtime_checkable
class ExecutorControl(Protocol):
    """Admin side of the executor socket. Peer-credential matrix (SO_PEERCRED, checked per connection, no config switch):
    service uid -> exec, probe, status, set_on(False); owner uid and uid 0 -> everything incl. set_on(True); any other uid -> connection closed, audited."""
    async def status(self) -> ExecutorStatus: ...
    async def set_on(self, on: bool, *, reason: str) -> None: ...  # True only from owner/root peers, else AccessDeniedError
