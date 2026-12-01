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
    agent_sock: str | None = None  # H14: SshExecutor sets SSH_AUTH_SOCK=<this>, IdentitiesOnly, no IdentityFile; None while locked => BridgeLockedError
    ticket: str | None = None  # H1: wire ticket from TicketMinter.mint; None only for ping. The adapter sends `csb-gate v2 <ticket> <hex>...`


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
        """Run the fixed harmless probe (doctor/alias test): remote command `csb-gate v2 ping` => stdout `csb-gate ok 2 <server_epoch_s> <key:yes|no>`; needs no ticket and reveals nothing else.
        Wire v2 (authoritative, Amendment 7; vectors in tests/fixtures/gate_wire_v2.json): `csb-gate v2 <ticket> <hex(arg)>...`; every arg non-empty and NUL-free (empty args are rejected with SshError). v1 is refused by the gate."""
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
class TicketMinter(Protocol):
    """H1. Mints one-time execution tickets for the target gate. Per-alias secret in cfg.ticket.key_dir (0600). Wire contract: docs/CONTRACT-AMENDMENT-7.md §1.
    ticket = "<iat>-<exp>-<nonce32>-<reqhash64>-<mac64>" ([0-9a-f-] only; iat/exp decimal epoch seconds; reqhash = sha256 hex of the approval/request id; mac = HMAC-SHA256 hex)."""
    def mint(self, alias: str, argv: tuple[str, ...], request_hash: str) -> str:
        """H14: key comes from SecretVault.get("ticket/<alias>") (BridgeLockedError when locked). Raises TicketError when the key is missing/unreadable (fail closed). Never logs key or ticket MAC."""
        ...

    def rotate(self, alias: str, key: str | None = None) -> str:
        """A9: key=None generates a fresh 64-hex key; a given key (64 hex) is installed as-is (target-first rotation). Atomically replace the bridge-side file (0600), return the hex key for the target installer. Old key stops verifying once the target is updated."""
        ...

    def destroy(self, alias: str | None = None) -> None:
        """Delete bridge-side key(s) (panic). After this no ticket can be minted: fail closed."""
        ...


@runtime_checkable
class SecretVault(Protocol):
    """H14. Encrypted-at-rest secrets (bridge SSH key, per-alias ticket keys, TOTP secret, tunnel credential).
    Crypto: scrypt (stdlib hashlib) derives KEK from passphrase; KEK wraps a random 32-byte DEK; each secret = AES-256-GCM(DEK, nonce12, AAD=name) via `cryptography` (AESGCM). No homemade primitives.
    Plaintext only in process memory (bytearray, best-effort zeroed on lock) or the 0600 tmpfs credential file. Never logged/serialised."""
    @property
    def unlocked(self) -> bool: ...

    def init(self, passphrase: str) -> None:
        """Create vault.json. Raises WeakPassphraseError (len/entropy/banned) or CsbError if it exists."""
        ...

    def unlock(self, passphrase: str, *, peer_uid: int | None = None) -> None:
        """Derive KEK, unwrap DEK, load every secret into memory. Raises UnlockFailedError (details retry_after_s) on wrong passphrase/rate limit (publishes UnlockFailed); constant-time-ish, same error for all causes. Publishes BridgeUnlocked."""
        ...

    def lock(self, reason: Literal["off", "idle", "panic", "stop", "cli"]) -> None:
        """Idempotent. Wipe DEK + secrets, publish BridgeLocked. Callers also stop SshAgent and delete the tmpfs credential."""
        ...

    def get(self, name: str) -> bytes:
        """Names: "ssh_key", "ticket/<alias>", "totp", "tunnel_credential". Raises BridgeLockedError when locked, CsbError when absent."""
        ...

    def put(self, name: str, secret: bytes) -> None:
        """Encrypt + atomically write <dir>/<name>.enc (0600). Requires unlocked (or init flow)."""
        ...

    def change_passphrase(self, old: str, new: str) -> None:
        """Rewrap DEK only (secrets untouched). Applies the same strength rules."""
        ...

    def migrate_plaintext(self, paths: dict[str, str], discard: tuple[str, ...] = ()) -> list[str]:
        """`csb secrets encrypt`: name->plaintext path; encrypt, fsync, verify decrypt, then overwrite-and-unlink the plaintext (best-effort secure delete; documented as not guaranteed on CoW/SSD). Returns names migrated. `discard`: names whose plaintext is deleted WITHOUT migration (legacy TOTP)."""
        ...

    def plaintext_leftovers(self) -> list[str]:
        """Doctor: configured secret paths that still exist unencrypted (=> FAIL)."""
        ...


@runtime_checkable
class SshAgent(Protocol):
    """H14. Private ssh-agent spawned by the bridge (never the user's agent). Socket <vault.runtime_dir>/agent.sock (dir 0700, sock 0600). `ssh-agent -a <sock> -t <idle_window_s> -D`."""
    def start(self, key: bytes, lifetime_s: int) -> str:
        """Spawn agent, load key via stdin-fed ssh-add (no key file on disk), return socket path. Raises SshError on failure."""
        ...

    def stop(self) -> None:
        """Kill agent, remove socket. Idempotent."""
        ...

    @property
    def socket_path(self) -> str | None: ...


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
    def plan(self, alias: str, gate_script: str, authorized_line: str, gate_conf: str, *, via_user_ssh: str, ticket_key: str | None = None) -> str: ...
    async def install(self, alias: str, gate_script: str, authorized_line: str, gate_conf: str, *, via_user_ssh: str, ticket_key: str | None = None) -> None:
        """H1: ticket_key (64 hex) is written to GATE_TICKET_KEY_PATH (root 0600, atomic) + GATE_NONCE_DIR (0700) created; None => existing key untouched (install without a key leaves the gate refusing everything)."""
        ...
    async def uninstall(self, alias: str, *, via_user_ssh: str) -> None: ...
    async def status(self, alias: str, *, via_user_ssh: str) -> Mapping[str, Any]:
        """Always contains {"installed": bool} (key block AND gate present); adapters may add more keys (v2: "gate_version", "ticket_key": bool, "hostkey_fp")."""
        ...
    async def rotate_ticket_key(self, alias: str, ticket_key: str, *, via_user_ssh: str) -> None:
        """H1: atomically replace GATE_TICKET_KEY_PATH on the target and clear GATE_NONCE_DIR. Confirmation as install."""
        ...
    async def prune_backups(self, alias: str, keep: int, *, via_user_ssh: str, dry_run: bool = False) -> Sequence[str]:
        """H12: delete ONLY csb-created backups (exact names `authorized_keys.csb-bak.<ts>` / `gate.conf.csb-bak.<ts>` / `csb-gate.csb-bak.<ts>` that csb wrote) keeping the newest `keep` per file; returns removed (or would-be) paths. Never touches other files (e.g. authorized_keys.bak*)."""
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


# ================= Amendment 3: builtin OAuth authorization server =================
# Value types are persisted by OAuthStore. Secrets (codes, tokens, consent codes) cross these types ONLY as sha256 hex digests ("*_hash").
ClientKind = Literal["dcr", "cimd"]
TokenKind = Literal["access", "refresh"]
TokenStatus = Literal["active", "used", "revoked"]
ConsentState = Literal["not_required", "pending", "approved", "denied"]
RevokeReason = Literal["cli", "reuse", "panic", "off", "totp_reset", "expired", "client_deleted"]


@dataclass(frozen=True, slots=True)
class OAuthClient:
    client_id: str  # dcr: random; cimd: the https metadata URL
    client_name: str
    redirect_uris: tuple[str, ...]  # each already allowlisted
    kind: ClientKind
    registered_at: datetime
    last_used_at: datetime | None = None
    consented: bool = False  # a grant of this client was approved via CLI (consent_scope="client")


@dataclass(frozen=True, slots=True)
class AuthTxn:
    """A pending /authorize request awaiting the owner's TOTP (+ optional CLI consent). Server-side; the browser only holds `txn_id` + `csrf`."""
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
    consent: ConsentState
    consent_code: str | None  # short display code ("K7QM-2XPD"), plaintext by Amendment 5: ttl=txn ttl, set None when consent is approved; never logged/audited/notified; None when not_required
    totp_ok: bool = False  # TOTP accepted, waiting for CLI consent
    remote_addr: str | None = None  # Amendment 11: requester IP (H7-resolved) captured at begin_authorization; shown by `consents`/the wizard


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


LoginStatus = Literal["redirect", "wait_consent", "invalid_code", "locked", "expired", "bad_csrf", "denied"]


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
    async def pending_consents(self, now: datetime) -> Sequence[AuthTxn]: ...  # consent == "pending", not expired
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
    """Application facade (use cases register_client/begin_authorization/login/consent/exchange/refresh/verify/revoke/...). Consumed by the
    SDK-provider adapter, the login-page adapter, the builtin AccessVerifier, control ops and the CLI. Publishes events (events.py).
    Errors: ClientRegistrationError, LoginLockedError, ConsentNotFoundError, SessionNotFoundError, TotpNotEnrolledError, OAuthStoreError, AccessDeniedError."""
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
        """Order: txn exists -> csrf (const-time) -> lockout check (global + client) -> TOTP match -> claim_totp_step (replay) -> consent gate -> mint AuthCode.
        Failures record lockout + publish LoginFailed/LoginLockedOut. Never reveals which check failed beyond LoginStatus."""
        ...
    async def poll_login(self, txn_id: str, csrf: str) -> LoginResult: ...  # wait page refresh: redirect once consent approved
    async def approve_consent(self, code: str, *, actor: str) -> AuthTxn: ...  # `csb consent <code>`; case-insensitive, ignores '-'; ConsentNotFoundError
    async def deny_consent(self, code: str, *, actor: str) -> AuthTxn: ...  # Amendment 6: `csb consent --deny`; clears the code, consent="denied"; ConsentNotFoundError
    async def pending_consents(self) -> Sequence[AuthTxn]: ...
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
    """Parsed CLI flags. None = ask (interactive) or auto-default/refuse (non-interactive). Never carries the passphrase or a TOTP code."""
    assume_yes: bool = False
    check_only: bool = False
    reconfigure: tuple[str, ...] = ()  # step ids forced to re-run
    aliases: tuple[str, ...] | None = None
    hostname: str | None = None
    tunnel_name: str | None = None
    service_user: str = "csb"
    allow_wsl_automount: bool = False  # the single global change; default No
    consent_timeout_s: int = 300
    skip_consent: bool = False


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


@dataclass(frozen=True, slots=True)
class PendingConsent:
    consent_request_id: str
    client_name: str
    ip: str | None


@dataclass(frozen=True, slots=True)
class HostKeyCheck:
    alias: str
    fingerprint: str
    status: Literal["match", "mismatch", "unknown"]  # keyscan vs owner known_hosts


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
    or raises ConfigError("--<flag> is required") when none; secret()/code() raise ConfigError without a TTY."""
    def secret_twice(self, prompt: str, why: str) -> str: ...  # /dev/tty, no echo, entered twice, never via flag/env
    def secret(self, prompt: str, why: str) -> str: ...  # Amendment 11: /dev/tty, no echo, entered once (unlock an existing vault)
    def notice(self, title: str, lines: Sequence[str]) -> None: ...  # Amendment 11: non-blocking info panel (never prompts, never fails)
    def code(self, prompt: str, why: str) -> str: ...  # /dev/tty 6 digits
    def text(self, question: str, why: str, default: str | None) -> str: ...
    def confirm(self, question: str, why: str, default: bool) -> bool: ...
    def checklist(self, question: str, why: str, items: Sequence[tuple[str, str]], preselected: Sequence[str]) -> list[str]: ...
    def show_qr(self, uri: str) -> None: ...
    async def wait_consent(self, poll: Callable[[], Awaitable[PendingConsent | None]], timeout_s: int) -> PendingConsent | None: ...  # spinner; Ctrl-C/timeout -> None


@runtime_checkable
class HostProbe(Protocol):
    """Read-only detectors (adapters)."""
    def cloudflared(self) -> CloudflaredInfo: ...
    async def egress_ip(self) -> str | None: ...
    async def ssh_aliases(self) -> Sequence[str]: ...  # concrete Host names from the owner's ssh config (no wildcards)
    async def host_key(self, alias: str) -> HostKeyCheck: ...  # ssh-keyscan vs owner known_hosts
    def is_wsl(self) -> bool: ...
    def mnt_writable_exposed(self) -> bool: ...


@dataclass(frozen=True, slots=True)
class ConfigState:
    status: Literal["absent", "invalid", "bad_perms", "ok"]
    cfg: Any = None  # set only when status == "ok"
    detail: str = ""


@runtime_checkable
class SetupHost(Protocol):
    """Read-only host/daemon detectors the steps need beyond the other setup ports (Amendment 11; adapter: SystemHostProbe, wired in composition).
    Only the `*_target`, `ensure_keys` and `alias_test` members act on the world; everything else is side-effect free."""
    def is_root(self) -> bool: ...
    def missing_tools(self) -> Sequence[str]: ...  # systemd, ssh, uv/python
    def owner_name(self) -> str: ...  # the invoking owner (SUDO_USER or current), used for the hostname proposal
    def service_user_exists(self, name: str) -> bool: ...
    def install_ok(self, user: str) -> bool: ...  # tree readable by user, same version as running, install.json + config-path present
    def config_state(self, path: Path) -> ConfigState: ...  # ok requires no placeholders and root:<user> 0640
    def creds_path(self, user: str, tunnel_name: str) -> Path: ...  # where the tunnel credentials live for the service user
    def creds_present(self, user: str, tunnel_name: str) -> bool: ...  # exists, 0600, owned by user
    def dns_routed(self, hostname: str) -> bool: ...
    def unit_ready(self) -> bool: ...  # hardened unit installed, linger, enabled
    def harden_clean(self, *, allow_wsl_automount: bool) -> bool: ...
    def vault_exists(self) -> bool: ...
    def keys_present(self) -> bool: ...  # bridge key + ticket keys in the vault
    async def ensure_keys(self) -> None: ...  # generated inside the daemon (no plaintext on disk)
    def totp_confirmed(self) -> bool: ...
    async def host_key_line(self, alias: str) -> str: ...  # full "<type> <base64>" of the alias' scanned key
    async def target_installed(self, alias: str) -> bool: ...
    async def target_plan(self, alias: str) -> str: ...
    async def install_target(self, alias: str) -> None: ...  # daemon ticket_key_new -> push via owner ssh -> commit local
    async def alias_test(self, alias: str) -> bool: ...
    async def bridge_on(self) -> None: ...  # Amendment 12: `csb on` minus the unlock (vault already unlocked): key in the agent, tunnel up; idempotent
    async def has_grants(self) -> bool: ...  # some MCP client is already authorized
    async def doctor_failures(self) -> Sequence[str]: ...  # one line per FAIL check


@runtime_checkable
class HostProvisioner(Protocol):
    """Privileged, idempotent host mutations (adapter wraps the existing service install/harden/helpers code; runs as root and
    delegates to the service user with the right ownerships; creates NOTHING under root's HOME)."""
    def ensure_service_user(self, name: str) -> None: ...
    def install_tree(self, user: str) -> Path: ...  # /opt/csb (bin/tools/python a+rX, from the running install)
    def write_pointers(self, config_path: Path, install_root: Path) -> None: ...  # /etc/csb/install.json + config-path
    def write_config(self, user: str, config_path: Path, text: str) -> None: ...  # root:<user> 0640
    def install_unit(self, user: str) -> None: ...  # hardened unit, linger, enabled, not started
    def harden(self, *, allow_wsl_automount: bool) -> Sequence[str]: ...  # returns actions applied/skipped
    def update_cloudflared(self) -> str: ...  # scripts/update-cloudflared.sh (sha256-verified); returns new version
    def copy_tunnel_credentials(self, src: Path, user: str) -> Path: ...  # into the service user's state dir, 0600; src untouched
    def create_tunnel(self, name: str) -> tuple[str, Path]: ...  # `cloudflared tunnel create` (needs cert.pem); returns (id, credentials)
    def route_dns(self, tunnel: str, hostname: str) -> None: ...  # `cloudflared tunnel route dns` (idempotent: "already exists" = ok)


@runtime_checkable
class DaemonControl(Protocol):
    """The running (service-user) daemon via its control socket. Reuses the first-run use case of feat/on-first-run:
    `start_unlocked` creates the vault when absent, else unlocks."""
    def reachable(self) -> bool: ...
    def locked(self) -> bool: ...
    async def start_unlocked(self, passphrase: str) -> None: ...
    async def enrol_totp(self) -> str: ...  # returns otpauth URI
    async def confirm_totp(self, code: str) -> None: ...
    async def pending_consents(self) -> Sequence[PendingConsent]: ...
    async def decide_consent(self, consent_request_id: str, approve: bool) -> None: ...
