"""SSOT config schema (frozen). Provider-agnostic: no project/company specifics anywhere. ONE declaration of every setting/constant lives here.
File: $XDG_CONFIG_HOME/csb/config.toml (0600). Derived artefacts are generated, never hand-edited."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

SCHEMA_VERSION: Literal[1] = 1
DEFAULT_PORT = 8765
DEFAULT_SERVICE_USER = "csb"
MCP_PATH = "/mcp"
CLAUDE_REDIRECT_URI = "https://claude.ai/api/mcp/auth_callback"
CLAUDE_CLIENT_METADATA_URL = "https://claude.ai/oauth/mcp-oauth-client-metadata"  # Claude's published OAuth client identity (Client ID Metadata Document)
OAUTH_SCOPE = "csb"  # the single scope of the builtin authorization server
OAUTH_AUTHORIZE_PATH = "/authorize"
OAUTH_TOKEN_PATH = "/token"
OAUTH_REGISTER_PATH = "/register"
OAUTH_REVOKE_PATH = "/revoke"
OAUTH_LOGIN_PATH = "/login"  # csb-served HTML login page (TOTP)
OAUTH_AS_METADATA_PATH = "/.well-known/oauth-authorization-server"
OAUTH_PRM_PATH = "/.well-known/oauth-protected-resource"  # + MCP_PATH (RFC 9728 §3.1)
TOTP_DIGITS = 6
TOTP_PERIOD_S = 30
GATE_PATH = "/usr/local/sbin/csb-gate"
GATE_CONF_PATH = "/etc/csb/gate.conf"  # fail-closed: gate refuses when absent
GATE_WIRE_VERSION = "v2"  # remote command: `csb-gate v2 <ticket> <hex(arg)>...`; ping = `csb-gate v2 ping` (Amendment 7; v1 is refused by the gate)
GATE_TICKET_KEY_PATH = "/etc/csb/ticket.key"  # target side: 64 hex chars (32 bytes), root 0600
GATE_NONCE_DIR = "/var/lib/csb/nonces"  # target side: one dir per used ticket nonce ("<exp>-<nonce>"), root 0700
SYSTEM_CONFIG_POINTER = "/etc/csb/config-path"  # written by `csb service install` (root:root 0644, one line: absolute config path)
ACCESS_JWT_HEADER = "Cf-Access-Jwt-Assertion"
DEFAULT_EGRESS_CHECK_URL = "https://api.ipify.org"  # neutral public "what is my IP" endpoint (plain-text body); replaceable via [bridge] egress_check_url


class _M(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ServerCfg(_M):
    bind_host: Literal["127.0.0.1"] = "127.0.0.1"  # anything else is a validation error
    port: int = Field(DEFAULT_PORT, ge=1024, le=65535)
    path: str = MCP_PATH
    max_concurrent: int = Field(2, ge=1, le=16)
    rate_limit_per_min: int = Field(20, ge=1, le=600)
    service_user: str = DEFAULT_SERVICE_USER


class ServiceCfg(_M):
    mdwe: bool = True  # A9: systemd MemoryDenyWriteExecute=yes in the generated unit


class BridgeCfg(_M):
    idle_auto_off_minutes: int = Field(120, ge=0)  # no tool call for N minutes => bridge turns itself off (0 = disabled)
    egress_check_url: str = DEFAULT_EGRESS_CHECK_URL  # https GET returning the public egress IP; "" = disabled (only if EVERY alias has allow_any_source)

    @field_validator("egress_check_url")
    @classmethod
    def _https(cls, v: str) -> str:
        if v and not v.startswith("https://"):
            raise ValueError("bridge.egress_check_url must be https (or empty to disable)")
        return v


class LockoutCfg(_M):
    """Exponential login lockout (TOTP brute-force protection). Persisted; survives restarts."""
    client_max_failures: int = Field(5, ge=1, le=20)  # failed TOTP entries per client_id within window_s => lock that client
    global_max_failures: int = Field(10, ge=1, le=100)  # failed TOTP entries from ANY client within window_s => lock all logins
    window_s: int = Field(600, ge=60, le=86400)
    base_s: int = Field(60, ge=10, le=3600)  # first lock duration; doubles per consecutive lockout
    max_s: int = Field(86400, ge=60, le=604800)  # cap


class BuiltinAuthCfg(_M):
    """[auth.builtin]: csb is its own OAuth 2.1 authorization server (TOTP login). Issuer/resource derive from tunnel.hostname (https only)."""
    # --- clients ---
    allowed_redirect_uris: tuple[str, ...] = (CLAUDE_REDIRECT_URI,)  # exact match only; DCR + CIMD redirect_uris must all be in this list
    allow_loopback_redirects: bool = False  # also accept http://127.0.0.1:<any>/..., http://localhost:<any>/... (testing only; doctor WARN)
    allowed_client_metadata_urls: tuple[str, ...] = (CLAUDE_CLIENT_METADATA_URL,)  # CIMD: only these https client_id URLs are ever fetched; () disables CIMD
    allow_dcr: bool = True  # RFC 7591 /register
    max_clients: int = Field(10, ge=1, le=100)  # cap on registered (DCR) clients
    dcr_per_hour: int = Field(20, ge=1, le=1000)  # global /register rate limit
    client_idle_gc_days: int = Field(30, ge=1, le=365)  # DCR clients without grants/use are deleted
    max_pending_txns_per_client: int = Field(10, ge=1, le=100)  # H9: pending /authorize transactions per client_id; excess => 429 temporarily_unavailable
    max_pending_txns: int = Field(50, ge=1, le=1000)  # H9: global cap on pending transactions
    # --- consent ---
    require_cli_consent_for_new_client: bool = True  # login page shows a code; owner must run `csb consent <code>` on the host
    consent_scope: Literal["grant", "client"] = "grant"  # "grant": every new grant (re-login after expiry too); "client": only the first grant of a client_id
    # --- tokens ---
    access_token_ttl_s: int = Field(3600, ge=60, le=86400)
    session_max_age_days: int = Field(30, ge=1, le=365)  # absolute grant lifetime; afterwards TOTP (+consent) again
    refresh_reuse_grace_s: int = Field(10, ge=0, le=60)  # >0 tolerates a retried refresh of the just-rotated token (returns 400 invalid_grant, no family revoke)
    auth_code_ttl_s: int = Field(60, ge=10, le=120)
    login_ttl_s: int = Field(300, ge=60, le=900)  # lifetime of a pending authorization (login page)
    max_active_grants: int = Field(5, ge=1, le=50)
    revoke_grants_on_off: bool = False  # `csb off` also revokes every grant (panic ALWAYS revokes all)
    # --- TOTP ---
    totp_secret_file: str = "~/.local/state/csb/totp.secret"  # 0600, service-user owned; never logged
    totp_label: str = "csb"  # issuer label in the otpauth:// URI (account = tunnel.hostname)
    totp_window: int = Field(1, ge=0, le=1)  # accepted +/- time steps
    lockout: LockoutCfg = LockoutCfg()
    # --- storage ---
    store_path: str = "~/.local/state/csb/oauth.db"  # sqlite, 0600

    @field_validator("allowed_redirect_uris", "allowed_client_metadata_urls")
    @classmethod
    def _no_wildcards(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        for u in v:
            if "*" in u or "#" in u:
                raise ValueError("no wildcards/fragments: exact URIs only")
        return v

    @field_validator("allowed_client_metadata_urls")
    @classmethod
    def _cimd_https_path(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        for u in v:
            if not u.startswith("https://") or u.count("/") < 3:
                raise ValueError("client metadata URLs must be https with a path component")
        return v


class AuthCfg(_M):
    """Identity provider for the MCP endpoint. provider selects the AccessVerifier adapter."""
    provider: Literal["cloudflare_access", "oidc_jwt", "builtin"] = "cloudflare_access"  # `csb init` writes "builtin"
    allowed_emails: tuple[str, ...] = ()  # claim allowlist (email by default); required (>=1) unless provider=builtin
    audience: str = ""  # Access AUD tag (cloudflare_access) or OIDC `aud`; required unless provider=builtin (builtin: audience = https://<tunnel.hostname><server.path>)
    builtin: BuiltinAuthCfg = BuiltinAuthCfg()  # used only when provider=builtin
    # cloudflare_access
    team_domain: str | None = None  # e.g. "myteam.cloudflareaccess.com"
    # oidc_jwt (generic)
    issuer: str | None = None
    jwks_url: str | None = None
    identity_claim: str = "email"
    extra_required_claims: dict[str, str] = Field(default_factory=dict)  # claim -> exact value
    algorithms: tuple[Literal["RS256", "ES256"], ...] = ("RS256",)
    require_mfa_claim: bool = False  # amr must contain "mfa"
    jwks_cache_ttl_s: int = Field(3600, ge=60, le=86400)
    leeway_s: int = Field(30, ge=0, le=30)
    jwt_header: str = ACCESS_JWT_HEADER  # oidc_jwt also accepts Authorization: Bearer

    @model_validator(mode="after")
    def _provider_fields(self) -> AuthCfg:
        if self.provider != "builtin" and (not self.allowed_emails or not self.audience):
            raise ValueError("auth.allowed_emails (>=1) and auth.audience are required unless provider=builtin")
        return self


class TunnelCfg(_M):
    """provider selects the TunnelController adapter. 'none' = bring-your-own reverse proxy/tunnel:
    csb only serves on 127.0.0.1 and `csb off` stops the server; ingress is the user's job."""
    provider: Literal["cloudflare", "none"] = "cloudflare"  # future: ngrok, tailscale_funnel
    hostname: str  # public hostname, e.g. "csb.example.com"
    name: str | None = None  # cloudflare: named tunnel to use/create
    credentials_file: str | None = None  # path only
    bin: str = "cloudflared"
    api_token_file: str | None = None  # path to 0600 file with scoped provider API token (optional)
    account_id: str | None = None
    min_version: str = "2026.11.2"  # doctor WARN when the installed tunnel binary is older (cloudflare: cloudflared CalVer YYYY.M.P)


class SshCfg(_M):
    key_path: str = "~/.local/state/csb/ssh/id_ed25519"
    known_hosts_path: str = "~/.local/state/csb/ssh/known_hosts"
    connect_timeout_s: int = Field(10, ge=1, le=60)
    exec_timeout_s: int = Field(60, ge=1, le=600)
    max_output_bytes: int = Field(262144, ge=1024, le=8388608)
    ssh_bin: str = "ssh"


class AliasCfg(_M):
    host: str  # HostName
    user: str
    port: int = Field(22, ge=1, le=65535)
    proxy_jump: str | None = None  # must reference another configured alias
    host_key_fingerprint: str  # SHA256:... pinned at `alias add`
    host_key: str  # full pinned key "<type> <base64>"; known_hosts is generated from it (part of drift detection)
    egress_cidrs: tuple[str, ...] = ()  # used for authorized_keys from=
    read_patterns: tuple[str, ...] = ()  # per-alias additions to global read allowlist
    target_gate: bool = True  # csb-gate expected installed
    allow_inline_approval: bool = False  # H2: elicitation (answered by the MCP client itself) may GRANT only if true AND "elicitation" in approval.grant_channels. RISK: a stolen token then self-approves.
    read_without_approval: bool = False  # ssh_read on this alias skips approval; default False => ssh_read requires approval (exec always does)
    allow_any_source: bool = False  # authorized_keys from= is required unless true (then warn)


class PolicyCfg(_M):
    # Regex-free: each pattern is an argv glob list, e.g. "systemctl status *" matched token-wise (shlex-split pattern).
    read_allowlist: tuple[str, ...] = ("ls *", "cat *", "tail *", "head *", "df *", "uptime", "systemctl status *", "journalctl *", "docker ps *")
    deny_patterns: tuple[str, ...] = ("rm -rf /*", "mkfs*", "dd if=*", ":(){*")
    forbid_metachars_in_read: bool = True  # ; & | ` $( > < newline => never "read"
    redact_patterns: tuple[str, ...] = (r"(?i)(password|passwd|token|secret|api[_-]?key)\s*[=:]\s*\S+", r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")


class WebhookCfg(_M):
    url: str  # POST JSON {approval_id, alias, argv, expires_at}; NOTIFY-ONLY (no approval callback)
    secret_file: str | None = None  # HMAC-SHA256 signing key path


class NtfyCfg(_M):
    server: str = "https://ntfy.sh"
    topic: str  # unguessable; treat as secret -> prefer topic_file
    topic_file: str | None = None
    token_file: str | None = None


class TelegramCfg(_M):
    bot_token_file: str
    chat_id: str


class ApprovalCfg(_M):
    channels: tuple[Literal["elicitation", "cli", "ntfy", "telegram", "webhook"], ...] = ("elicitation", "cli")
    ttl_s: int = Field(120, ge=10, le=900)  # timeout => deny
    grant_channels: tuple[Literal["cli", "elicitation"], ...] = ("cli",)  # H2: only these channels may GRANT; others (e.g. elicitation) are informational and their "approve" is ignored (InlineApprovalIgnored)
    mode: Literal["first_wins"] = "first_wins"
    max_failures: int = Field(3, ge=1, le=1000)  # A9: denied/expired approvals per caller within 10 min before new requests are refused
    failure_lockout_s: int = Field(300, ge=1, le=86400)  # A9: how long new requests are refused after max_failures
    ntfy: NtfyCfg | None = None
    telegram: TelegramCfg | None = None
    webhook: WebhookCfg | None = None


class TicketCfg(_M):
    """H1: signed one-time execution tickets (HMAC-SHA256, per-target secret). The gate refuses any command without a valid ticket."""
    ttl_s: int = Field(60, ge=5, le=60)  # expiry - issued_at; the gate also enforces <= 60
    skew_s: int = Field(5, ge=0, le=30)  # gate tolerance on its own clock; doctor FAILs when |offset| > skew_s, WARNs > skew_s/2
    key_dir: str = "~/.local/state/csb/tickets"  # <alias>.key, 64 hex chars, 0600, dir 0700 (service user)


class VaultCfg(_M):
    """H14: secrets at rest are AES-256-GCM encrypted under a DEK wrapped by scrypt(passphrase). Passphrase never in config/env/args."""
    dir: str = "~/.local/state/csb/vault"  # vault.json (salt, kdf params, wrapped DEK) + <name>.enc, dir 0700, files 0600
    runtime_dir: str = ""  # "" => $XDG_RUNTIME_DIR/csb (tmpfs, 0700); holds agent.sock + tunnel credential only while ON
    scrypt_log2_n: int = Field(17, ge=15, le=22)  # N=2**17, r=8, p=1 (~128 MiB, ~0.5 s); params stored in vault.json, read from there on unlock
    min_passphrase_len: int = Field(12, ge=10)
    min_entropy_bits: int = Field(50, ge=40)  # estimated (length x charset-class + banned list); violation => WeakPassphraseError
    unlock_max_failures: int = Field(5, ge=1, le=20)  # consecutive wrong passphrases before lockout
    unlock_lockout_s: int = Field(60, ge=10)  # doubles per consecutive lockout, capped at 3600; in-memory + audited
    agent_bin: str = "ssh-agent"


class AuditCfg(_M):
    path: str = "~/.local/state/csb/audit.jsonl"
    fsync: bool = True
    max_arg_chars: int = Field(2000, ge=100)
    rotate_mb: int = Field(50, ge=1)  # H7: rotation = new segment file (audit.jsonl.<n>); old segments are never renamed/truncated; the chain continues via prev hash
    trust_cf_connecting_ip: bool = True  # H7: record CF-Connecting-IP as remote_addr ONLY when tunnel.provider=cloudflare AND the TCP peer is loopback; never otherwise
    security_window_h: int = Field(24, ge=1, le=720)  # H6: look-back for doctor/status "recent security events"


class Config(_M):
    schema_version: Literal[1] = SCHEMA_VERSION
    server: ServerCfg = ServerCfg()
    bridge: BridgeCfg = BridgeCfg()
    service: ServiceCfg = ServiceCfg()
    auth: AuthCfg
    tunnel: TunnelCfg
    ssh: SshCfg = SshCfg()
    policy: PolicyCfg = PolicyCfg()
    approval: ApprovalCfg = ApprovalCfg()
    ticket: TicketCfg = TicketCfg()
    vault: VaultCfg = VaultCfg()
    audit: AuditCfg = AuditCfg()
    aliases: dict[str, AliasCfg] = Field(default_factory=dict)  # key = ssh alias name (allowlist)

    @model_validator(mode="after")
    def _egress_check_disabled_needs_any_source(self) -> Config:
        bad = sorted(n for n, a in self.aliases.items() if not a.allow_any_source)
        if not self.bridge.egress_check_url and bad:
            raise ValueError(f"bridge.egress_check_url is empty (egress check disabled) but aliases lack allow_any_source: {', '.join(bad)}")
        return self
