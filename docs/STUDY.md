# claude-ssh-bridge (`csb`) — Design Study & Work Breakdown

Status: design frozen v1. Frozen contract files: `src/csb/ports.py`, `events.py`, `errors.py`, `config/schema.py`, this study (CLI table §9, tree §15). Implementers never edit them; changes need an explicit architect "contract change" commit.

## 1. Problem & verified facts

Goal: an MCP client — primarily a Claude Code **cloud** session (Anthropic infra) — runs SSH commands on the user's servers **through the user's own machine**, using named SSH aliases, with ON/OFF from the CLI, as safely as possible. The product is **agnostic** (§17): any number of aliases/targets, any tunnel provider, any OIDC identity provider, any MCP client, any approval/notification channel, Linux/macOS/WSL2.

Facts relied upon (official docs):
| # | Fact | Source |
|---|------|--------|
| F1 | Connector traffic to remote MCP servers originates from **Anthropic's backend**, not the user's machine; OAuth authorization is kept in claude.ai. So the MCP server must be publicly reachable (tunnel) and authenticated. | code.claude.com/docs/en/mcp.md — "How connectors reach Claude Code" |
| F2 | Per-tool rules `mcp__<server>__<tool>` (`ask`/`deny`); org connector tool controls can force "prompts on every call". | code.claude.com/docs/en/permissions.md, mcp.md |
| F3 | MCP **elicitation** (form mode) supported; shown as cards in claude.ai/code / Desktop. | mcp.md — "Respond to MCP elicitation requests" |
| F4 | Cloudflare **MCP server portals** + **Managed OAuth** front an MCP/HTTP app; redirect URI `https://claude.ai/api/mcp/auth_callback`. | developers.cloudflare.com/cloudflare-one/access-controls/ai-controls/mcp-portals/ ; .../http-apps/managed-oauth/ |
| F5 | Origin must validate the Access JWT in `Cf-Access-Jwt-Assertion` with team certs `https://<team>.cloudflareaccess.com/cdn-cgi/access/certs` and the app **AUD tag**; service tokens (`CF-Access-Client-Id/Secret`) are an alternative. | Cloudflare Access "Validate JWTs" docs |
| F6 | Cloud sessions expire while waiting for approval ⇒ waits short (TTL default 120 s) and resumable (`ssh_poll`). | task statement / mcp.md |

Trust chain (default providers): `MCP client → (claude.ai connector OAuth) → Cloudflare Access (owner identity + MFA) → cloudflared tunnel → 127.0.0.1 csb MCP server (re-validates JWT) → policy/approval → ssh with bridge key (from=egress IP, restrict, command=csb-gate) → target`.
Defence in depth: any single layer compromised must not yield unapproved arbitrary execution (approval + gate hold even if the identity layer is abused, for `ssh_exec`).

## 2. Threat model
| ID | Threat | Mitigations |
|----|--------|-------------|
| T1 | Attacker reaches the MCP URL directly (bypassing Access/tunnel) | S1,S2 |
| T2 | Forged/expired/other-app JWT, JWKS poisoning/outage | S2 |
| T3 | Prompt injection makes the agent run destructive/exfil commands | S7–S10 |
| T4 | Local shell injection via alias/argv | S3,S4 |
| T5 | Alias outside allowlist / ProxyJump abuse | S4,S5 |
| T6 | Compromise of csb process → local machine takeover | S3,S5,S6 |
| T7 | Bridge key stolen and used elsewhere | S11,S12 |
| T8 | Replay of approval / approval for different command | S9 |
| T9 | Approval fatigue / flood / DoS | S13 |
| T10 | Output bomb / hang | S6 |
| T11 | Log tampering / secret leakage in logs | S14,S15 |
| T12 | Insecure perms / secrets in repo / service rewriting its own policy | S16 |
| T13 | Host key spoofing (MITM) | S5 |
| T14 | Forgotten-open bridge | S17 |
| T15 | Config drift between SSOT and generated artefacts | S18 |

## 3. Security controls
| ID | Control | Threat |
|----|---------|--------|
| S1 | Server binds `127.0.0.1` only (schema literal; other value = validation error). Rejects `Host` ≠ configured hostname/localhost. mTLS unnecessary: only the local tunnel agent reaches it. | T1 |
| S2 | ASGI middleware calls `AccessVerifier.verify` on **every** request (no auth caching): signature via JWKS (cached `jwks_cache_ttl_s`, refetch on unknown `kid`, rate-limited), `iss`, `aud`, `exp`/`nbf` (leeway ≤30 s), identity claim ∈ `allowed_emails` (case-insensitive exact), algs pinned (never `none`/HS*), optional `amr` mfa. Missing/invalid ⇒ 401, **fail closed** (JWKS unreachable ⇒ deny). Emits `AccessDenied`. | T1,T2 |
| S3 | Dedicated unprivileged OS user (`server.service_user`); `csb service install` creates it (Linux `useradd --system`; macOS `sysadminctl`/dscl role account; else "degraded same-user mode", doctor WARN). systemd hardening: `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome=tmpfs` + `BindReadOnlyPaths=<config>` + `BindPaths=<state>` (config/state under $HOME stay reachable), `PrivateTmp`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`, `CapabilityBoundingSet=`, `ReadWritePaths=<state>`. | T6 |
| S4 | No generic shell tool; only §7 tools. SSH only to aliases in `config.aliases` (allowlist; else `AliasNotAllowedError`); alias name `^[A-Za-z0-9_.-]{1,64}$`. Local exec via `create_subprocess_exec` argv list; AST guard bans `shell=True`/`os.system`. | T4,T5 |
| S5 | Own key + own generated ssh_config fragment, used with `-F`: `IdentityFile <bridge key>`, `IdentitiesOnly yes`, `StrictHostKeyChecking yes`, `UserKnownHostsFile <pinned>`, `GlobalKnownHostsFile /dev/null`, `UpdateHostKeys no`, `BatchMode yes`, `ConnectTimeout`, `ForwardAgent no`, `ClearAllForwardings yes`, `ForwardX11 no`, `PermitLocalCommand no`, plus CLI `-o ClearAllForwardings=yes -a -x -T`. User's `~/.ssh/config` never `Include`d. ProxyJump only to other configured aliases. Host key fingerprint pinned at `alias add` after interactive confirmation. | T5,T6,T13 |
| S6 | Per-call `exec_timeout_s` (kill process group), `max_output_bytes` (streamed cap, truncate+flag), `max_concurrent` semaphore, scrubbed env (`PATH`,`HOME`,`LANG` only; no `SSH_AUTH_SOCK`). | T6,T10 |
| S7 | Two classes: `ssh_read` (argv matches read allowlist, no deny hit, no metachars/interpreters) ⇒ no extra approval; `ssh_exec` ⇒ approval. Classification server-side only; `ssh_read` called with non-read argv ⇒ `PolicyDeniedError` (never silently upgraded). | T3 |
| S8 | Deny patterns hard-block even with approval. | T3 |
| S9 | Approval FSM (§5.2): bound to `request_hash = sha256(len-prefixed alias, argv…, request_id)`, one-time (CONSUMED), TTL, timeout ⇒ deny, constant-time compare; execution re-hashes real argv right before spawn; approver recorded. | T3,T8 |
| S10 | Target-side `csb-gate`: independent second policy enforcement (optional read-only mode). | T3,T6 |
| S11 | Target `authorized_keys`: `from="<egress>",restrict,command="/usr/local/sbin/csb-gate" ssh-ed25519 AAAA… csb-bridge@<host>`; `restrict` kills pty/forwarding/agent/X11/rc. | T7 |
| S12 | Own key per machine; `csb key rotate`; key passphrase-less ⇒ protected by 0600 + service user + `from=` + gate. | T7 |
| S13 | Token-bucket per caller (`rate_limit_per_min`), `max_concurrent`, max 5 pending approvals; excess ⇒ `RateLimitedError` + `RateLimitHit`. | T9 |
| S14 | Audit JSONL: `O_APPEND`, best-effort `chattr +a`/`chflags sappnd`, hash chain `sha256(prev ‖ canonical_json)`, fsync, genesis constant; `csb audit verify`; head hash shown in `status`. | T11 |
| S15 | `policy.redact_patterns` applied to argv/stdout/stderr **before** audit and notifier messages; args truncated to `max_arg_chars`. (Output returned to the client is size-capped, not redacted.) | T11 |
| S16 | Config `~/.config/csb/config.toml`: owner = admin, mode ≤0640 group service user, **not writable by service user**. Loader refuses (`InsecurePermissionsError`) world-readable/writable, group-writable config; key files not 0600/owned by service user; secret files too open. Config holds paths/ids only. `.gitignore` blocks keys/tokens. | T12 |
| S17 | Kill switch: `state.json` `enabled` checked per request (unreadable ⇒ disabled). `csb off` = state disabled + `TunnelController.disable_ingress` + stop server. `csb panic` = off + `panic_locked=true` (server refuses even if started) + key `chmod 000`/renamed `.revoked` + prints revocation steps (`csb target uninstall`, delete connector in client, disable identity app). `csb on --clear-panic` required to resume. | T14 |
| S18 | SSOT + generators + drift detection (§8.3). | T15 |

## 4. Architecture (hexagonal, event driven)
```
cli (typer) ─┐                        ┌─ adapters: openssh, cloudflared|none, cf_api,
mcp adapter ─┼─► application (use cases) ─► ports (Protocols) ◄─┤  jwks(cloudflare_access|oidc_jwt),
             │        │ publishes             ▲                  │  ntfy, telegram, webhook, file audit,
             │        ▼                       │ implemented by   └─ config_toml, supervisors, event_bus, clock, oob approval
             │   EventBus ──► subscribers (audit, notifier, metrics, status cache)
             └─ composition.py (ONLY place importing adapters; provider registries)
domain (pure): classification, policy, approval FSM, audit chain, ratelimit, hashing
```
Rules (AST-enforced): `csb.domain` imports only stdlib + `csb.events/errors`; `csb.application` imports domain/ports/events/errors/config.schema only; `subprocess`/`create_subprocess_*`/`socket` only under `csb.adapters`; only `composition.py` (+ `cli/main.py` calling it) imports adapters.

### 4.1 Admin control channel
`csb approve|deny|pending|off|on|status` talk to the running server over a **Unix socket** `$XDG_RUNTIME_DIR/csb/control.sock` (0660, service group, `SO_PEERCRED` uid ∈ {admin, service}). Pending approvals in memory + `pending.json` (restart safe). Server not running ⇒ `on/off/status` operate on `state.json` + tunnel directly.

### 4.2 Execution flow (`ssh_exec`)
1. MCP request → middleware verifies identity (S2) → `AccessClaims`.
2. `ExecuteCommand`: enabled/panic check, rate limit, alias allowlist; emit `CommandRequested`.
3. Domain `classify(...)` → read|exec (+deny) → `CommandClassified`.
4. exec (or `ssh_read` on an alias without `read_without_approval`): `Approval` PENDING → `ApprovalRequested`; fan out concurrently to all configured `ApprovalChannel`s; first decision wins, others `cancel`; deadline = ttl.
5. GRANTED → re-hash, consume → `CommandStarted` → `SshExecutor.run` → `CommandCompleted|Failed`.
6. Denied/expired ⇒ typed error; `ApprovalDenied|Expired`.
7. If no channel decides within the MCP request budget (`mcp_wait_s=100`, or all `unavailable`), tool returns `{status:"pending", approval_id}`; the client later calls `ssh_poll(approval_id)` which executes once if GRANTED, unconsumed, unexpired (F6).

## 5. Domain

### 5.1 Classification (pure)
`classify(alias, argv, policy, alias_cfg) -> Classification`
- argv non-empty, each arg ≤4096 chars, no NUL, total ≤16 KiB.
- deny: any `deny_patterns` token-glob (pattern `shlex.split`, `fnmatch` per token, trailing `*` = rest) matching `shlex.join(argv)` ⇒ `denied`.
- read iff (a) a pattern in `read_allowlist ∪ alias.read_patterns` matches token-wise, (b) `argv[0]` ∉ interpreter set `{sh,bash,zsh,dash,python*,perl,ruby,node,env,sudo,xargs,…}`, (c) if `forbid_metachars_in_read`: no arg contains `; & | \` $( ) > < \n`, (d) unsafe-flag table (`find -exec/-delete`, `sed -i`, …) ⇒ exec.
- Else exec. Hypothesis properties: never `read` with metachar; deterministic; adding a deny pattern never turns exec→read.

### 5.2 Approval FSM
`PENDING → GRANTED → CONSUMED`; `PENDING → DENIED`; `PENDING → EXPIRED`; `GRANTED → EXPIRED`. Pure `(Approval, input, now) -> Approval | raises` (`ApprovalReplayError`/`ApprovalExpiredError`). `consume` requires GRANTED, `now<expires_at`, `hmac.compare_digest(hash)`. First decision wins.
`request_hash = sha256(b"csb1" ‖ per field u32be(len)‖bytes)` over (alias, argv items, request_id). `approval_id = secrets.token_urlsafe(16)`; CLI accepts unique ≥6-char prefix.

### 5.3 Audit chain: `GENESIS="0"*64`; `compute_hash(prev, seq, ts, type, payload)` over canonical JSON (sorted keys, no spaces, UTF-8); `verify_chain`.
### 5.4 Rate limiter: pure token bucket, clock injected.

## 6. Events (frozen in `events.py`) — producer / consumer matrix
| Event | Producer | Consumers |
|---|---|---|
| CommandRequested | ExecuteCommand | audit, metrics |
| CommandClassified | ExecuteCommand | audit |
| CommandRejected | ExecuteCommand | audit, notifier(low) |
| ApprovalRequested | RequestApproval | audit, notifier (push), oob-queue |
| ApprovalGranted/Denied/Expired | DecideApproval / expiry timer | audit, notifier, ExecuteCommand |
| CommandStarted/Completed/Failed | ExecuteCommand | audit, metrics, status cache |
| BridgeEnabled/Disabled | SetBridgeState | audit, notifier, status cache |
| PanicTriggered | Panic | audit, notifier(high) |
| AccessDenied | MCP middleware | audit, notifier(rate-limited), metrics |
| ConfigDriftDetected | CheckDrift | audit |
| RateLimitHit | ExecuteCommand | audit, metrics |
Semantics: emitted **after** state is persisted; handlers async and isolated (failure logged). **Exception**: on the exec path the audit write for `CommandRequested`/`ApprovalGranted`/`CommandStarted` is awaited *before* acting (write-ahead audit); audit failure ⇒ fail closed. Guard: every class in `ALL_EVENTS` has ≥1 producer (`publish(X(`) and ≥1 consumer (`subscribe(X`).

## 7. MCP surface (official `mcp` SDK, streamable HTTP `/mcp`, STATEFUL sessions (elicitation is a server→client request and needs a session); auth verified on every request; any MCP client)
| Tool | Input | Behaviour |
|---|---|---|
| `ssh_list_aliases` | – | alias names + host + read patterns |
| `ssh_read` | alias, argv[] | read-class only; else PolicyDenied |
| `ssh_exec` | alias, argv[], reason? | classify; approval if exec; returns stdout/stderr/exit/truncated |
| `ssh_poll` | approval_id | resume (§4.2.7) |
| `bridge_status` | – | enabled, pending count, last call |
Result contract: every tool returns ONE JSON text content; errors set `isError` and the text contains `"<code>: <msg>"` (code from `errors.py`); approved `ssh_exec` (and approval-gated `ssh_read`) results include `approval_id`.
Annotations: `ssh_read` `readOnlyHint`; `ssh_exec` `destructiveHint`. Elicitation form shows alias + exact argv (`shlex.join` + JSON) + short code + expiry; field `decision` approve|deny. Recommended client-side layer (Claude): `.claude/settings.json` `permissions.ask: ["mcp__csb__ssh_exec"]`, `allow: ["mcp__csb__ssh_read","mcp__csb__ssh_list_aliases"]` (F2).

## 8. SSOT configuration

### 8.1 Example `config.toml` (placeholders only)
```toml
schema_version = 1

[bridge]
idle_auto_off_minutes = 120   # 0 = disabled

[server]
bind_host = "127.0.0.1"
port = 8765
path = "/mcp"
max_concurrent = 2
rate_limit_per_min = 20
service_user = "csb"

[auth]                                   # AccessVerifier adapter
provider = "cloudflare_access"           # or "oidc_jwt"
team_domain = "myteam.cloudflareaccess.com"
audience = "<AUD tag>"
allowed_emails = ["me@example.com"]
# oidc_jwt: issuer = "https://idp.example.com/", jwks_url = "https://idp.example.com/.well-known/jwks.json",
#           identity_claim = "email", extra_required_claims = { hd = "example.com" }
require_mfa_claim = false

[tunnel]                                 # TunnelController adapter
provider = "cloudflare"                  # or "none" (bring your own reverse proxy)
hostname = "csb.example.com"
name = "my-tunnel"                       # existing named tunnel is reused
credentials_file = "~/.cloudflared/<uuid>.json"
bin = "cloudflared"
api_token_file = "~/.config/csb/cf_api_token"   # optional, 0600

[ssh]
key_path = "~/.local/state/csb/ssh/id_ed25519"
known_hosts_path = "~/.local/state/csb/ssh/known_hosts"
connect_timeout_s = 10
exec_timeout_s = 60
max_output_bytes = 262144

[policy]
read_allowlist = ["ls *", "cat *", "tail *", "head *", "df *", "uptime", "systemctl status *", "journalctl *", "docker ps *"]
deny_patterns = ["rm -rf /*", "mkfs*", "dd if=*"]
forbid_metachars_in_read = true

[approval]
channels = ["elicitation", "cli", "ntfy"]   # plugins: elicitation|cli|ntfy|telegram|webhook
ttl_s = 120
[approval.ntfy]
server = "https://ntfy.sh"
topic = "unused-if-topic_file"
topic_file = "~/.config/csb/ntfy_topic"

[audit]
path = "~/.local/state/csb/audit.jsonl"

[aliases.prod-db]
host = "db.example.com"
user = "deploy"
port = 22
host_key_fingerprint = "SHA256:abc..."
host_key = "ssh-ed25519 AAAA..."          # full pinned key; known_hosts is generated from it
read_without_approval = false           # true => ssh_read skips approval on this alias
allow_any_source = false                # from= required unless true (then warning)
egress_cidrs = ["198.51.100.7/32"]       # RFC 5737 doc range
read_patterns = ["pm2 status"]

[aliases.web-1]
host = "web.example.com"
user = "deploy"
host_key_fingerprint = "SHA256:def..."
egress_cidrs = ["198.51.100.7/32"]
```
### 8.2 Field table
Authoritative = `config/schema.py` (every field/type/default/bounds declared once; `csb config show --schema` emits JSON schema; CLI help derived). Sections: `server`, `auth` (`provider`, `allowed_emails`, `audience`, `team_domain`, `issuer`, `jwks_url`, `identity_claim`, `extra_required_claims`, `algorithms`, `require_mfa_claim`, `jwks_cache_ttl_s`, `leeway_s≤30`, `jwt_header`), `tunnel` (`provider`, `hostname`, `name`, `credentials_file`, `bin`, `api_token_file`, `account_id`), `ssh`, `policy`, `approval` (`channels`, `ttl_s 10–900`, `ntfy`, `telegram`, `webhook`, `approve_read`), `audit`, `aliases.<name>`. `extra="forbid"` everywhere. Provider-specific required fields (e.g. `team_domain` for cloudflare_access, `issuer`+`jwks_url` for oidc_jwt) are checked by `csb config validate` using each adapter's `validate_config(cfg)` hook. Runtime state (`enabled`, `panic_locked`) lives in `state.json` via `ConfigStore.write_state`, not config.

### 8.3 Generated artefacts & drift
| Artefact | Generator | Location |
|---|---|---|
| cloudflared ingress YAML (hostname→`http://127.0.0.1:port`, catch-all `http_status:404`; disabled variant = catch-all only) | `generators.cloudflared` | `$state/cloudflared.yml` |
| ssh_config fragment | `generators.ssh_config` | `$state/ssh/config` |
| authorized_keys line | `generators.authorized_keys` | stdout/target |
| csb-gate + `gate.conf` | `generators.gate` (template `resources/csb-gate.sh`) | target |
| systemd user unit / launchd plist | `generators.service` | supervisor path |
| connector instructions + settings snippet | `generators.connector` | stdout |
Each generated file starts `# GENERATED by csb from config.toml sha256=<hash> — DO NOT EDIT`. Drift = regenerate in memory, compare bytes ⇒ `ConfigDriftError` (`validate --strict`), WARN in doctor, `ConfigDriftDetected`; `csb config apply` is the only writer. Constants exist only in `config/schema.py`.

## 9. CLI surface (typer, entry `csb`)
Global: `--json` (`{ok,data|error:{code,message}}`), `--config PATH`, `-q`, `-v`, `--yes` (never skips `panic` clear or `target install` confirmation). Exit codes: 0 ok; 1 internal; 2 usage/config (perms/drift); 10–15 policy/access/approval; 20–23 ssh; 30–31 tunnel/provider API; 40 target install; 50 audit tampered; 60 doctor FAIL; 130 aborted (values from `errors.py`).

| Command | Flags | Behaviour |
|---|---|---|
| `csb init` | `--non-interactive`, `--auth-provider`, `--team-domain`, `--audience`, `--issuer`, `--jwks-url`, `--email` (repeat), `--tunnel-provider`, `--hostname`, `--tunnel-name`, `--port`, `--import-aliases a,b`, `--no-service-user`, `--force` | wizard; writes SSOT 0640; dirs; bridge key |
| `csb config show` | `--schema`, `--effective` | config (no secrets) / JSON schema |
| `csb config validate` | `--strict` | schema + provider hooks + perms + drift; exit 2 |
| `csb config set <key> <value>` | | typed set, validate, atomic write |
| `csb config edit` | | `$EDITOR` on temp copy, validate before replace |
| `csb config apply` | `--dry-run` | regenerate artefacts |
| `csb alias add <name>` | `--from-ssh-config` (default), `--host --user --port --proxy-jump`, `--egress-cidr`, `--yes-fingerprint SHA256:…` | `SshConfigResolver` = `ssh -G` (HostName/User/Port/ProxyJump/IdentityFile; in-process reader only if `ssh` is missing, with warning), keyscan ed25519, confirm fingerprint, pin |
| `csb alias remove <name>` | | removes alias + pin; target uninstall hint |
| `csb alias list` | | table/json |
| `csb alias test <name>` | `--all` | probe `csb-gate` with bridge key |
| `csb key generate` / `rotate` / `show-pub` | `--force`, `--commit` | ed25519 0600 service-owned |
| `csb target authorized-key <alias>` | | prints restricted line |
| `csb target install <alias>` | `--via <ssh-alias>`, `--dry-run`, `--yes` | via **user's existing access**; shows diff+commands; confirm; idempotent marker block; gate to `/usr/local/sbin/csb-gate` (root 0755) + `gate.conf` (`mode=enforce`, deny patterns always enforced target-side) + key line |
| `csb target uninstall <alias>` / `status <alias>` | same | reversible removal / state |
| `csb tunnel setup` | `--tunnel-name`, `--hostname`, `--api-token-file`, `--no-api` | provider cloudflare: with token automates DNS route, Access app + policy (emails + MFA), Managed OAuth, portal, redirect URI; else prints dashboard steps (§11). provider none: prints required proxy→`127.0.0.1:port` guidance |
| `csb tunnel status` | | version, running, connections, ingress state |
| `csb on` / `off` | `--clear-panic` (on) | enable/disable (S17) |
| `csb status` | | tunnel, server, public reachability (unauthenticated GET must NOT return 200 from csb), last N calls, pending, audit head, drift |
| `csb panic` | `--yes` | S17 |
| `csb service install|uninstall|status` | `--system`, `--user-unit` (default), `--create-user`, `--supervisor systemd_user|launchd|foreground` | `--create-user` (and `csb init`) create the service user via `ServiceUserManager` after explicit confirmation, else degraded same-user mode with warning; WSL2 needs `systemd=true` in `/etc/wsl.conf` else foreground `csb serve` |
| `csb serve` | | foreground server |
| `csb pending` / `approve <id>` / `deny <id>` | `--wait`, `--yes` | via control socket; shows alias + exact argv + code |
| `csb logs` | `-n`, `--follow`, `--since`, `--type` | audit tail |
| `csb audit verify` | | exit 50 on tamper |
| `csb doctor` | `--prod`, `--strict`, `--fix` | §12 |
| `csb connector instructions` | `--client claude|generic`, `--format text|json` | client setup steps; claude: connectors page + `.claude/settings.json` ask rules; generic: URL, auth expectations, tool list |

Platforms: Linux & macOS first-class; WSL2 supported (systemd note; VM idle stops service); Windows native unsupported v1 (use WSL2).

## 10. csb-gate (target side; POSIX `sh` only)
Wire format from `SshExecutor`: `ssh … <alias> -- csb-gate v1 <hex(arg0)> <hex(arg1)> …`; only `[0-9a-f ]` reaches the remote login shell, so args are never shell-interpreted; real shell needs explicit `["sh","-c","…"]` visible in approval. Gate: reads `SSH_ORIGINAL_COMMAND`, validates charset, hex-decodes to positional params (`printf`/`od`/`tr`), logs via `logger -t csb-gate` (syslog/journal), applies `/etc/csb/gate.conf` (`mode=readonly|open`, `deny=`, `read=` globs via `case`), `exec "$@"`. `v1` with zero args = ping (`csb-gate ok <ver>`). Empty args are rejected by the executor (cannot be represented). FAIL-CLOSED: missing/unreadable `gate.conf` ⇒ gate refuses everything (exit 126); `csb target install` always writes it. `command=` in authorized_keys makes it unbypassable. Works on any Linux/BSD/macOS target. Recommended dedicated target user (`--create-user`), no sudo by default. `from=` uses `egress_cidrs` (the user's machine egress IP); doctor compares current egress IP (configurable echo URL) and WARNs on mismatch; empty `egress_cidrs` ⇒ refused unless `allow_any_source = true` (then no `from=` + warning).

## 11. Cloudflare provider setup (printed by `csb tunnel setup --no-api`)
1. Tunnel: reuse existing named tunnel or create; csb runs its own `cloudflared tunnel --config $state/cloudflared.yml run <name>` (local ingress file so `csb off` cuts the hostname) — see open Q1.
2. Zero Trust → Access → self-hosted app for hostname; policy **Allow** owner email(s), **Require** MFA; enable **Managed OAuth** with redirect URI `https://claude.ai/api/mcp/auth_callback` (F4); optional MCP server portal.
3. Copy **AUD tag** + team domain into config.
4. Add custom connector `https://<hostname>/mcp` in the client; complete OAuth.
API token scopes: Access Apps & Policies Edit, Tunnel Edit, DNS Edit; 0600 file; used by CLI only, never by the server process.

## 12. Doctor checks
tunnel agent present+version (provider-specific; skipped for `none`); creds perms; ingress generated, not drifted, hostname→127.0.0.1:port; identity app/policy via API if token (emails-only, MFA, Managed OAuth, redirect URI); **verifier self-test** (locally minted JWKS: valid accepted; wrong aud/iss, expired, `alg=none`, HS256-confusion, unknown email rejected) + live JWKS fetch; unauthenticated request to public hostname must not reach server; server socket bound only to 127.0.0.1; service user ≠ root/admin; perms (config, key, known_hosts, audit, state); per alias: pinned host key, probe returns `csb-gate ok`, forbidden command refused by gate, `ssh -G` options show no forwarding; egress IP ∈ `from=`; audit chain; clock skew; `--prod`: end-to-end smoke through public hostname with a service token (read-only `uptime`), verify kill switch (off ⇒ refused) then restore. `PASS|WARN|FAIL` + remediation; `--json`.

## 13. Testing strategy (nothing executed at design time)
Layout `tests/`: `unit/` (pure + hypothesis), `contract/` (suites in `contract/suites/`, parametrized `[fake, real]`, real marked `integration`), `integration/` (real openssh ↔ sshd container via testcontainers; real MCP client ↔ server; JWT with local RSA JWKS on test HTTP server), `e2e/` (docker-compose: `sshd-target` with csb-gate, `csb`, `fake-access` JWKS/token issuer, `mcp-sim` client; scenarios read ok, exec approve via elicitation, deny, timeout, replay, kill switch, panic, fake ntfy/webhook), `regression/` (per-threat), `architecture/` (guards), `prod/` (`csb doctor --prod`).
Regression tests: `test_t4_shell_injection_alias_and_argv`, `test_t5_alias_outside_allowlist`, `test_t5_proxyjump_to_unlisted_host`, `test_t2_expired_jwt`, `test_t2_forged_signature`, `test_t2_wrong_audience_issuer_alg_none`, `test_t2_email_not_allowlisted`, `test_t2_jwks_unreachable_fail_closed`, `test_t8_replayed_approval`, `test_t8_approval_for_other_argv`, `test_t10_oversized_output_truncated`, `test_t10_timeout_kills_process_group`, `test_t12_perms_too_open_refused`, `test_t12_service_cannot_write_config`, `test_t15_config_drift_detected`, `test_t11_audit_tamper_detected`, `test_t11_secret_redacted`, `test_t14_panic_blocks_even_if_started`, `test_t3_readtool_nonread_rejected`, `test_t9_rate_limit`, `test_t1_non_loopback_bind_rejected`, `test_gate_rejects_unencoded_command`.
Architecture guards: domain/application import rules; single declaration of each constant (AST literal search for port number, redirect URI, gate path, header name outside `config/schema.py`/tests); no `shell=True`/`os.system`/`os.popen`; no subprocess outside `adapters/`; every event has producer+consumer; every port has fake + contract suite; every §9 command exists in the typer app; no f-string into ssh argv; `mypy --strict`; **agnostic guard** (§17.8).
**Dev flow:** (1) all WPs write code+tests in parallel against frozen contracts; (2) integrate; (3) loop `pytest -m "not e2e"` + `docker compose -f docker/compose.e2e.yml up --exit-code-from mcp-sim` ⇄ fix until green; (4) `csb doctor --prod`.

## 14. CI (`.github/workflows/ci.yml`, WP9)
Jobs: `lint` (ruff, mypy strict) · `unit` (py3.12/3.13 × ubuntu/macos; `pytest -m "not integration and not e2e" --cov`, domain coverage ≥90%) · `integration` (docker sshd) · `e2e` (compose) · `shellcheck -s sh` on gate + install.sh · `supply-chain` (`pip-audit`, `uv lock --check`) · `agnostic-guard`. Nightly: e2e. No secrets needed.

## 15. Directory tree (frozen)
```
claude-ssh-bridge/
├─ pyproject.toml  README.md  LICENSE  .gitignore  install.sh
├─ docs/{STUDY.md,SETUP.md,SECURITY.md}
├─ docker/{compose.e2e.yml,sshd-target/Dockerfile,fake-access/app.py,mcp-sim/sim.py}
├─ .github/workflows/ci.yml
├─ src/csb/
│  ├─ __init__.py  errors.py  events.py  ports.py  composition.py
│  ├─ config/{__init__,schema,loader,store,drift}.py
│  ├─ config/generators/{__init__,cloudflared,ssh_config,authorized_keys,gate,service,connector}.py
│  ├─ resources/csb-gate.sh
│  ├─ domain/{__init__,hashing,classification,approval,audit_chain,ratelimit}.py
│  ├─ application/{__init__,execute_command,request_approval,decide_approval,bridge_state,panic,alias_admin,target_admin,tunnel_admin,status,subscribers,doctor}.py
│  ├─ adapters/{__init__,clock,event_bus,ssh_openssh,target_installer,jwks_verifier,mcp_server,approval_elicitation,approval_oob,control_socket,audit_file,notify_ntfy,notify_telegram,notify_webhook,cloudflared,tunnel_none,cf_api,process_supervisor}.py
│  └─ cli/{__init__,main,output,cmd_init,cmd_config,cmd_alias,cmd_key,cmd_target,cmd_tunnel,cmd_runtime,cmd_service,cmd_approval,cmd_logs,cmd_doctor,cmd_connector}.py
└─ tests/{fakes/,unit/,contract/suites/,integration/,e2e/,regression/,architecture/,prod/}
```
Provider registries (`TUNNEL_PROVIDERS`, `AUTH_PROVIDERS`, `APPROVAL_CHANNELS`, `NOTIFIERS`, `SUPERVISORS`) live in `composition.py`; adding a provider = new adapter module + registry line + schema Literal.

## 16. Parallel work packages
All code against frozen `ports.py/events.py/errors.py/schema.py`. Fakes come from WP9; others may use tiny local stubs under their own test dir. Owned paths are disjoint.

| ID | Goal | Owns | Provides / consumes | Tests | Cx | Deps |
|----|------|------|---------------------|-------|----|------|
| WP1 | Pure domain | `src/csb/domain/*`, `tests/unit/domain/**` | `classify`, `redact`, `Approval` FSM, `request_hash`, chain fns, `TokenBucket` | unit + hypothesis (metachar never read), FSM table, hash vectors, chain tamper | sonnet | – |
| WP2 | SSOT config, store, generators, gate | `config/{loader,store,drift}.py`, `config/generators/*`, `resources/csb-gate.sh`, `tests/unit/config/**`, `tests/regression/test_t12_*`, `test_t15_*` | `ConfigStore` impl (tomllib/tomli-w, perms checks, atomic 0600/0640 write, state.json), pure-string generators, POSIX gate | roundtrip, perms refusal, drift, golden files, gate under `dash`/`sh` (integration marker) | sonnet | – |
| WP3 | OpenSSH executor + target installer | `adapters/{ssh_openssh,target_installer}.py`, `tests/contract/test_ssh_openssh.py`, `tests/integration/test_ssh_*.py`, `tests/regression/test_t4_*`, `test_t5_*`, `test_t10_*`, `test_t13_*` | `SshExecutor`, `TargetInstaller`; takes ssh_config path/`Config` via constructor (no import of WP2) | contract fake+real, injection, timeout kills group, output cap, host-key mismatch | sonnet | – |
| WP4 | Identity verifiers + MCP server + elicitation | `adapters/{jwks_verifier,mcp_server,approval_elicitation}.py`, `tests/contract/test_access_verifier.py`, `tests/integration/test_mcp_*.py`, `tests/regression/test_t1_*`, `test_t2_*`, `test_t3_*` | `AccessVerifier` ×2 (`cloudflare_access`, `oidc_jwt`, shared JWKS core), `ApprovalChannel("elicitation")`; tools call `ToolFacade` port (execute/poll/list/status) declared in `ports.py` | JWT matrix per provider, JWKS rotation/outage, middleware every request, loopback bind, elicitation approve/deny/unavailable | sonnet | – |
| WP5 | Use cases, bus, clock, composition | `application/*` (except `doctor.py`), `adapters/{clock,event_bus}.py`, `composition.py`, `tests/unit/application/**`, `tests/regression/test_t8_*`, `test_t9_*`, `test_t14_*` | `ExecuteCommand`, `RequestApproval`, `DecideApproval`, `SetBridgeState`, `Panic`, `Status`, admin use cases; subscriber wiring; provider registries | flows with fakes: read, exec approve/deny/expire/replay, write-ahead audit fail-closed, rate limit, panic | sonnet | WP1 (signatures below) |
| WP6 | Audit sink, notifiers, OOB approval, control socket | `adapters/{audit_file,notify_ntfy,notify_telegram,notify_webhook,approval_oob,control_socket}.py`, `tests/contract/test_audit_sink.py`, `test_notifier.py`, `test_approval_oob.py`, `tests/regression/test_t11_*` | `AuditSink`, `Notifier`×3, `ApprovalChannel("cli")` (+webhook callback) | append/verify/tamper/rotate, redaction, httpx MockTransport, peer-cred | sonnet (notifiers: haiku) | WP1 (chain fn) |
| WP7 | Tunnel/provisioning/supervisors | `adapters/{cloudflared,tunnel_none,cf_api,process_supervisor}.py`, `tests/contract/test_tunnel_controller.py`, `test_process_supervisor.py`, `tests/unit/adapters/test_cf_api.py` | `TunnelController`×2, `CloudflareApi`, `ProcessSupervisor` (systemd_user, launchd, foreground) | MockTransport for API, fake cloudflared script, unit rendering in tmp dir | sonnet | – |
| WP8 | CLI + doctor | `cli/*`, `application/doctor.py`, `tests/unit/cli/**` | typer commands §9 via `composition.build()`; doctor §12 | CliRunner per command: exit codes, `--json` shape, confirmations, table↔app check | sonnet | WP5 (composition API) |
| WP9 | Test infra, fakes, guards, CI, e2e | `tests/{fakes,architecture,e2e,prod}/**`, `tests/contract/suites/**`, `tests/conftest.py`, `docker/**`, `.github/workflows/ci.yml` | fake per port; contract suites; AST + agnostic guards; compose e2e | the guards + e2e scenarios | sonnet | – |
| WP10 | Docs & installer | `docs/SETUP.md`, `docs/SECURITY.md`, `install.sh`, `README.md` | per-OS setup, WSL note, Cloudflare dashboard steps, generic-OIDC/BYO-proxy setup, revocation runbook | shellcheck on install.sh | haiku | – |

Frozen domain signatures (WP1 implements; WP5/WP6 consume), all under `csb.domain.*`:
```python
# hashing.py
def request_hash(alias: str, argv: Sequence[str], request_id: str) -> str
# classification.py
@dataclass(frozen=True) class Classification: command_class: CommandClass; matched_rule: str|None; denied: bool; deny_rule: str|None
def classify(alias: str, argv: Sequence[str], policy: PolicyCfg, alias_cfg: AliasCfg) -> Classification
def redact(text: str, patterns: Sequence[str], max_chars: int) -> str
# approval.py
@dataclass(frozen=True) class Approval: approval_id; request_hash; request_id; alias; argv; state: Literal["PENDING","GRANTED","DENIED","EXPIRED","CONSUMED"]; created_at; expires_at; decided_by: str|None; channel: str|None
def new_approval(approval_id, request_id, alias, argv, now, ttl_s) -> Approval
def grant(a, approver, channel, now) -> Approval; def deny(a, approver, channel, now) -> Approval; def expire(a, now) -> Approval
def consume(a, actual_request_hash: str, now) -> Approval
# audit_chain.py
GENESIS: str; def compute_hash(prev_hash, seq, ts, event_type, payload) -> str
def verify_chain(records: Sequence[AuditRecord]) -> AuditVerifyReport
# ratelimit.py
class TokenBucket: def __init__(self, per_min: int, now: float); def allow(self, now: float) -> bool
```
Merge order: WP9 + WP1/2/3/4/6/7/10 parallel → WP5 → WP8 → integration loop.

## 17. Agnosticism (hard requirement)
1. **No project specifics**: no company/project names, real IPs, hostnames, tunnel names in code, defaults, fixtures, docs. Examples only `prod-db`, `web-1`, `example.com`, RFC 5737 IPs. Any number of aliases, all from config.
2. **Tunnel**: `TunnelController` port; `tunnel.provider = "cloudflare" | "none"`. `cloudflared` adapter first/complete; `none` = BYO reverse proxy (csb serves 127.0.0.1 only; `off` stops the server; doctor skips tunnel checks). Extension: new `adapters/tunnel_<name>.py` + `TUNNEL_PROVIDERS` entry + schema Literal (ngrok, tailscale_funnel future).
3. **Identity**: `AccessVerifier` adapters `cloudflare_access` and `oidc_jwt` (issuer, `jwks_url`, audience, `identity_claim`, `extra_required_claims`, algs RS256/ES256, `Authorization: Bearer` or configured header). Same fail-closed S2 rules. Selected by `auth.provider`.
4. **MCP client**: plain streamable-HTTP MCP; Claude connector is the documented primary; `csb connector instructions --client claude|generic`. Elicitation optional (`unavailable` ⇒ other channels / `ssh_poll`).
5. **Approval/notify plugins**: registry keyed by `approval.channels` (`elicitation|cli|ntfy|telegram|webhook`); webhook = HMAC-signed POST, NOTIFY-ONLY (no approval callback). Unknown name ⇒ config error.
6. **OS**: Linux + macOS first-class; `ProcessSupervisor` adapters `systemd_user`, `launchd`, `foreground`; WSL2 supported; Windows native unsupported.
7. **Targets**: any SSH server (Linux/BSD/macOS); gate is POSIX `sh` only; `shellcheck -s sh` in CI.
8. **Guard** `tests/architecture/test_agnostic.py`: scans all tracked files for (a) forbidden tokens from `tests/architecture/forbidden_tokens.txt` (configurable list; entries stored as sha256 of the lowercased token so the list itself leaks nothing; scanner hashes every word/identifier n-gram), (b) IPv4/IPv6 literals other than RFC 5737/3849, loopback, `0.0.0.0`, (c) hostnames outside an allowlist (`example.com|org|net`, `localhost`, `*.cloudflareaccess.com`, `ntfy.sh`, `github.com`, `claude.ai`, `code.claude.com`, `developers.cloudflare.com`, `api.telegram.org`, `anthropic.com`).

## 18. Open questions (for the user)
1. Ingress control (cloudflare provider): run a **separate csb-managed cloudflared** (local ingress file so `csb off` truly cuts the hostname) next to the existing tunnel's connector, or reuse the existing tunnel's remote-managed ingress via API token?
2. Accept `sudo` once to create the `csb` service user (else degraded same-user mode)?
3. Auto-off timer (off after N idle minutes) in v1?
4. Is your egress IP static (for `from=`)? If dynamic: DDNS hostname in `from=`, or omit `from=` for those targets?
5. First push channel: ntfy or Telegram? Should `ssh_read` be approval-free for all aliases (e.g. production DBs) or per-alias opt-in (`approve_read`)?
6. Confirm Windows native unsupported (WSL2 only).

## Amendment 1
Full list and rationale: `docs/CONTRACT-AMENDMENT-1.md`. Summary (a–v):
a. `[bridge] idle_auto_off_minutes: int = 120` (0 = disabled). b. `AliasCfg.read_without_approval = False` (global `approve_read` removed; default: `ssh_read` needs approval). c. `AliasCfg.allow_any_source = False` (`from=` required unless true; warning). d. `AliasCfg.host_key` pinned full key; known_hosts generated from it and drift-checked. e. `EgressMismatchError` (`egress_mismatch`, exit 24); serving refused. f. Gate wire v1 authoritative (`csb-gate v1 <hex(arg)>...`, empty args rejected, ping = `csb-gate v1`). g. Gate fail-closed (missing `gate.conf` ⇒ refuse; install always writes it). h. MCP transport stateful streamable HTTP, auth on every request. i. `ApprovalChannel.request` must be awaited inside the tool-call task. j. `TargetInstaller.plan` + constructor confirm callback + `gate_conf` arg. k. `ToolFacade` is a port in `ports.py`. l. Webhook notify-only. m. MCP result contract (JSON text, `"<code>: <msg>"`, `approval_id`). n. `CliApprovalChannel.decide(approval_id, verdict, approver)` async. o. `TargetInstaller.status` ⇒ `{"installed": bool, ...}`. p. systemd `ProtectHome=tmpfs` + binds. q. audit `ts` is a tz-aware `datetime` hashed via `isoformat()` (domain and sink agree). r. `SystemdUserSupervisor.install` needs a subsequent `daemon-reload`. s. harness uses real adapters. t. forbidden list holds only sha256 hashes. u. frozen hashes re-recorded. v. SETUP/SECURITY/README updated.

## Amendment 2
Full list: `docs/CONTRACT-AMENDMENT-2.md`. Summary: a. `[bridge] egress_check_url: str` (https; default neutral public IP echo; `""` only with every alias `allow_any_source`); `CSB_EGRESS_ECHO_URL` env and local-address fallback removed (fail closed, `EgressMismatchError(reason="unknown")`). b. `composition.build` always calls the auth provider's validate hook (no exemption). c. `composition.build_cf_api`, `composition.validate_providers` used by the CLI. d. Port `SshConfigResolver` (`ssh -G`, adapter `ssh_config_resolver.py`). e. Port `ServiceUserManager` (adapter `service_user.py`), wired into `csb init` and `csb service install --create-user`; `target install --create-user` removed. f. `csb serve --allow-uid` (repeatable). g. `target install` writes `gate.conf` `mode=enforce` (deny always enforced target-side). h. INTEGRATION-NOTES https bullet fixed. i. forbidden-token re-scan.

## Amendment 3
Builtin OAuth authorization server (TOTP): `docs/STUDY-OAUTH.md`, `docs/CONTRACT-AMENDMENT-3.md`. New provider `builtin` (default of `csb init`), ports OAuthStore/TotpVerifier/ClientMetadataFetcher/OAuthService, 8 events, errors 16-19/51, `[auth.builtin]`.

## Amendments 3-5 (builtin OAuth)
See `docs/STUDY-OAUTH.md`, `docs/CONTRACT-AMENDMENT-{3,4,5}.md`, `docs/OAUTH-INTEGRATION-NOTES.md`.
