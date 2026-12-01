"""SSOT config schema (frozen). Provider-agnostic: no project/company specifics anywhere. ONE declaration of every setting/constant lives here.
Service mode: /etc/csb/config.toml, ROOT-owned, never writable by the service user (it carries the executor alias allowlist). NO secret lives in it;
secrets (TOTP seed, tunnel credential, oauth.db) are 0600 files owned by the service user in its STATE dir. Derived artefacts are generated, never hand-edited."""
from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

SCHEMA_VERSION: Literal[2] = 2  # Amendment 13: v1 (gate/vault/ticket model) configs are refused with a hint to run `csb migrate`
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
EXECUTOR_SOCKET_PATH = "/run/csb/executor.sock"  # root-side unit RuntimeDirectory=csb; socket group = service user, mode 0660, SO_PEERCRED enforced
EXECUTOR_STATE_PATH = "/var/lib/csb-executor/state.json"  # {"on": bool, "since": iso}; owned by the executor user, 0600; service user cannot read or write it
EXECUTOR_AUDIT_PATH = "/var/log/csb/executor.jsonl"  # hash-chained (domain.audit_chain), owned by the executor user
EXECUTOR_MAX_REQUEST_BYTES = 131072
STATE_FILE_MODE = 0o600
SYSTEM_CONFIG_POINTER = "/etc/csb/config-path"  # root:root 0644, one line: absolute config path
ACCESS_JWT_HEADER = "Cf-Access-Jwt-Assertion"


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
    idle_auto_off_minutes: int = Field(120, ge=0)  # no tool call for N minutes => bridge turns itself off AND revokes (when revoke_on_off) (0 = disabled)
    revoke_on_off: bool = True  # `csb off` and idle auto-off revoke every grant; `csb panic` ALWAYS revokes


class ExecutorCfg(_M):
    """The only privileged piece. Read by the executor from the ROOT-owned config (it refuses a config that is not root-owned or is group/other-writable)."""
    owner: str = ""  # account the executor runs as (its ~/.ssh config/keys are used, exactly like `ssh <alias>` typed by that account); "" => set by setup
    socket_path: str = EXECUTOR_SOCKET_PATH
    ssh_auth_sock: str | None = None  # optional agent socket of the owner for passphrase-protected keys; None = keys must be usable with BatchMode
    max_concurrent: int = Field(4, ge=1, le=32)
    max_timeout_s: int = Field(600, ge=1, le=3600)  # hard clamp over the request's timeout_s
    max_output_bytes: int = Field(8388608, ge=1024, le=67108864)  # hard clamp over the request's max_output_bytes
    idle_exit_s: int = Field(60, ge=5, le=3600)  # socket-activated: exit when no connection/child for this long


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
    # --- tokens ---
    access_token_ttl_s: int = Field(3600, ge=60, le=86400)
    session_max_age_days: int = Field(30, ge=1, le=365)  # absolute grant lifetime; afterwards TOTP again; configurable
    refresh_reuse_grace_s: int = Field(10, ge=0, le=60)  # >0 tolerates a retried refresh of the just-rotated token (returns 400 invalid_grant, no family revoke)
    auth_code_ttl_s: int = Field(60, ge=10, le=120)
    login_ttl_s: int = Field(300, ge=60, le=900)  # lifetime of a pending authorization (login page)
    max_active_grants: int = Field(5, ge=1, le=50)
    # --- TOTP ---
    totp_secret_file: str = "totp.secret"  # relative => under the service user's STATE dir; 0600, owned by the service user (NOT the root-owned config dir); never logged
    totp_label: str = "csb"  # issuer label in the otpauth:// URI (account = tunnel.hostname)
    totp_window: int = Field(1, ge=0, le=1)  # accepted +/- time steps
    lockout: LockoutCfg = LockoutCfg()
    # --- storage ---
    store_path: str = "oauth.db"  # sqlite, 0600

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
    credentials_file: str | None = None  # relative => under the service user's STATE dir (default "tunnel-credentials.json"); 0600 owned by the service user
    bin: str = "cloudflared"
    api_token_file: str | None = None  # path to 0600 file with scoped provider API token (optional)
    account_id: str | None = None
    min_version: str = "2026.11.2"  # doctor WARN when the installed tunnel binary is older (cloudflare: cloudflared CalVer YYYY.M.P)


class SshCfg(_M):
    """Defaults the daemon sends as request limits; the executor clamps them (ExecutorCfg). ssh identity/known_hosts are the OWNER's own (~/.ssh)."""
    connect_timeout_s: int = Field(10, ge=1, le=60)
    exec_timeout_s: int = Field(60, ge=1, le=600)
    max_output_bytes: int = Field(262144, ge=1024, le=8388608)
    ssh_bin: str = "ssh"


class AliasCfg(_M):
    """An exposed alias = a Host name from the owner's ssh config. Connection details are NOT stored (ssh resolves them)."""
    read_patterns: tuple[str, ...] = ()  # per-alias additions to the global read allowlist (used only when approval.mode = "writes")


class PolicyCfg(_M):
    # Regex-free: each pattern is an argv glob list, e.g. "systemctl status *" matched token-wise (shlex-split pattern).
    read_allowlist: tuple[str, ...] = ("ls *", "cat *", "tail *", "head *", "df *", "uptime", "systemctl status *", "journalctl *", "docker ps *")
    deny_patterns: tuple[str, ...] = ("rm -rf /*", "mkfs*", "dd if=*", ":(){*")
    forbid_metachars_in_read: bool = True  # ; & | ` $( > < newline => never "read"
    redact_patterns: tuple[str, ...] = (r"(?i)(password|passwd|token|secret|api[_-]?key)\s*[=:]\s*\S+", r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")


class ApprovalCfg(_M):
    """Optional command approval (CLI channel only). Default "none": tools run immediately once authenticated."""
    mode: Literal["none", "writes", "all"] = "none"  # writes = ssh_exec needs approval, ssh_read (allowlisted read) does not; all = both
    channels: tuple[Literal["cli"], ...] = ("cli",)
    ttl_s: int = Field(120, ge=10, le=900)  # timeout => deny
    max_failures: int = Field(3, ge=1, le=1000)
    failure_lockout_s: int = Field(300, ge=1, le=86400)


class AuditCfg(_M):
    path: str = "audit.jsonl"
    fsync: bool = True
    max_arg_chars: int = Field(2000, ge=100)
    rotate_mb: int = Field(50, ge=1)  # H7: rotation = new segment file (audit.jsonl.<n>); old segments are never renamed/truncated; the chain continues via prev hash
    trust_cf_connecting_ip: bool = True  # H7: record CF-Connecting-IP as remote_addr ONLY when tunnel.provider=cloudflare AND the TCP peer is loopback; never otherwise
    security_window_h: int = Field(24, ge=1, le=720)  # H6: look-back for doctor/status "recent security events"


class Config(_M):
    schema_version: Literal[2] = SCHEMA_VERSION
    server: ServerCfg = ServerCfg()
    bridge: BridgeCfg = BridgeCfg()
    service: ServiceCfg = ServiceCfg()
    executor: ExecutorCfg = ExecutorCfg()
    auth: AuthCfg
    tunnel: TunnelCfg
    ssh: SshCfg = SshCfg()
    policy: PolicyCfg = PolicyCfg()
    approval: ApprovalCfg = ApprovalCfg()
    audit: AuditCfg = AuditCfg()
    aliases: dict[str, AliasCfg] = Field(default_factory=dict)  # key = ssh alias name = the executor allowlist (enforced by the executor from this root-owned file)

    @field_validator("aliases")
    @classmethod
    def _alias_names(cls, v: dict[str, AliasCfg]) -> dict[str, AliasCfg]:
        for n in v:
            if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,63}", n):
                raise ValueError(f"alias {n!r}: only [A-Za-z0-9._-], max 64, must not start with '-' or '.'")
        return v
