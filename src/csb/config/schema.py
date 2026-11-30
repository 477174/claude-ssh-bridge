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
GATE_PATH = "/usr/local/sbin/csb-gate"
GATE_CONF_PATH = "/etc/csb/gate.conf"  # fail-closed: gate refuses when absent
GATE_WIRE_VERSION = "v1"  # remote command: `csb-gate v1 <hex(arg)>...`; ping = `csb-gate v1`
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


class BridgeCfg(_M):
    idle_auto_off_minutes: int = Field(120, ge=0)  # no tool call for N minutes => bridge turns itself off (0 = disabled)
    egress_check_url: str = DEFAULT_EGRESS_CHECK_URL  # https GET returning the public egress IP; "" = disabled (only if EVERY alias has allow_any_source)

    @field_validator("egress_check_url")
    @classmethod
    def _https(cls, v: str) -> str:
        if v and not v.startswith("https://"):
            raise ValueError("bridge.egress_check_url must be https (or empty to disable)")
        return v


class AuthCfg(_M):
    """Identity provider for the MCP endpoint. provider selects the AccessVerifier adapter."""
    provider: Literal["cloudflare_access", "oidc_jwt"] = "cloudflare_access"
    allowed_emails: tuple[str, ...] = Field(min_length=1)  # claim allowlist (email by default)
    audience: str  # Access AUD tag (cloudflare_access) or OIDC `aud`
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
    mode: Literal["first_wins"] = "first_wins"
    ntfy: NtfyCfg | None = None
    telegram: TelegramCfg | None = None
    webhook: WebhookCfg | None = None


class AuditCfg(_M):
    path: str = "~/.local/state/csb/audit.jsonl"
    fsync: bool = True
    max_arg_chars: int = Field(2000, ge=100)
    rotate_mb: int = Field(50, ge=1)


class Config(_M):
    schema_version: Literal[1] = SCHEMA_VERSION
    server: ServerCfg = ServerCfg()
    bridge: BridgeCfg = BridgeCfg()
    auth: AuthCfg
    tunnel: TunnelCfg
    ssh: SshCfg = SshCfg()
    policy: PolicyCfg = PolicyCfg()
    approval: ApprovalCfg = ApprovalCfg()
    audit: AuditCfg = AuditCfg()
    aliases: dict[str, AliasCfg] = Field(default_factory=dict)  # key = ssh alias name (allowlist)

    @model_validator(mode="after")
    def _egress_check_disabled_needs_any_source(self) -> Config:
        bad = sorted(n for n, a in self.aliases.items() if not a.allow_any_source)
        if not self.bridge.egress_check_url and bad:
            raise ValueError(f"bridge.egress_check_url is empty (egress check disabled) but aliases lack allow_any_source: {', '.join(bad)}")
        return self
