"""Doctor: read-only health checks. Pure evaluation over injected probes + ports (no adapters, no writes)."""
from __future__ import annotations

import re
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from functools import partial
from typing import Any, Literal
from urllib.parse import urlsplit

from csb.config.schema import Config
from csb.errors import (
    BridgeDisabledError,
    CsbError,
    ExecutorUnavailableError,
    HostKeyMismatchError,
    SshError,
)
from csb.ports import AuditSink, ExecutorControl, ProcessStatus, SshExecutor, TunnelController

Status = Literal["PASS", "WARN", "FAIL"]


@dataclass(frozen=True, slots=True)
class Check:
    name: str
    status: Status
    detail: str = ""

    def as_dict(self) -> dict[str, str]:
        return {"name": self.name, "status": self.status, "detail": self.detail}


@dataclass
class OAuthProbe:
    """builtin-OAuth read-only probes built by composition (problem lists; empty = ok)."""
    totp_problems: Callable[[], list[str]]  # enrolled+confirmed, 0600, owner
    store_problems: Callable[[], list[str]]  # oauth.db perms/owner
    metadata_problems: Callable[[], Awaitable[list[str]]]  # in-process ASGI GET PRM/AS metadata + 401 challenge
    lockout_problems: Callable[[], Awaitable[list[str]]] | None = None  # WARN: active lockout
    stale_session_problems: Callable[[], Awaitable[list[str]]] | None = None  # WARN: sessions older than 80% of session_max_age_days


@dataclass
class DoctorEnv:
    """Everything doctor may touch. Callables are the CLI's side-effect probes (all read-only)."""
    cfg: Config
    state: Mapping[str, Any]
    executor: SshExecutor
    executor_control: ExecutorControl
    tunnel: TunnelController
    audit: AuditSink
    service_status: Callable[[], Awaitable[ProcessStatus]]
    which: Callable[[str], str | None]  # executable lookup (PATH)
    jwks_status: Callable[[], Awaitable[str]]  # "ok" or failure text
    jwt_selftest: Callable[[], Awaitable[str]]  # raises on failure
    http_status: Callable[[str], Awaitable[int]]
    perm_problems: Callable[[], list[str]]
    drift: Callable[[], list[str]]
    secret_problems: Callable[[], list[str]]  # TOTP seed / oauth.db / tunnel credential: 0600, owned by the service user, in the state dir
    executor_env_problems: Callable[[], list[str]]  # owner account exists + has ~/.ssh; ssh_auth_sock (if configured) is a socket
    path_exists: Callable[[str], bool]
    socket_present: Callable[[], bool]
    public_url: str
    running_as_root: bool = False
    prod: bool = False
    oauth: OAuthProbe | None = None  # set for auth.provider=builtin
    extra: Sequence[Callable[[], Awaitable[Sequence[tuple[str, str, str]]]]] = ()  # DoctorCheck=(name, "ok"|"warn"|"fail", detail); WPs A/D/E/K (gate, tunnel, service, vault probes)
    now: Callable[[], datetime] | None = None  # security_events window anchor (clock.now)


async def _safe(name: str, fn: Callable[[], Awaitable[Check]]) -> Check:
    try:
        return await fn()
    except CsbError as e:
        return Check(name, "FAIL", f"{e.code}: {e}")
    except Exception as e:  # noqa: BLE001 - a broken probe is a FAIL, never a crash
        return Check(name, "FAIL", f"{type(e).__name__}: {e}")


def _lines(name: str, bad: Sequence[str], ok: str, level: Status = "FAIL") -> Check:
    return Check(name, level, "; ".join(bad)) if bad else Check(name, "PASS", ok)


async def _executor_checks(env: DoctorEnv) -> list[Check]:
    """Amendment 13: executor reachable / ON-OFF coherent with the bridge / allowlist == config aliases / owner environment."""
    cfg, out = env.cfg, []
    if not cfg.executor.owner:
        out.append(Check("executor.owner", "FAIL", "executor.owner is empty; run `sudo csb setup`"))
    else:
        out.append(Check("executor.owner", "PASS", f"executor runs as {cfg.executor.owner}"))
    out.append(_lines("executor.environment", env.executor_env_problems(), "owner ssh environment ok"))
    try:
        st = await env.executor_control.status()
    except CsbError as e:
        out.append(Check("executor.socket", "FAIL", f"{e.code}: {e}; check `systemctl status csb-executor.socket`"))
        return out
    out.append(Check("executor.socket", "PASS", f"{cfg.executor.socket_path} reachable"))
    enabled = bool(env.state.get("enabled"))
    if enabled and not st.on:
        out.append(Check("executor.state", "FAIL", "bridge enabled but executor OFF: every command is refused; run `sudo csb on`"))
    elif st.on and not enabled:
        out.append(Check("executor.state", "WARN", "executor ON while the bridge is disabled; run `sudo csb off`"))
    else:
        out.append(Check("executor.state", "PASS", "ON" if st.on else "OFF"))
    want, have = set(cfg.aliases), set(st.aliases)
    if want - have:
        out.append(Check("executor.aliases", "FAIL", f"not in the executor allowlist: {', '.join(sorted(want - have))}"))
    elif have - want:
        out.append(Check("executor.aliases", "WARN", f"executor allows aliases not in config: {', '.join(sorted(have - want))}"))
    else:
        out.append(Check("executor.aliases", "PASS", f"{len(want)} alias(es)"))
    return out


def _ssh_hint(name: str, e: CsbError, cfg: Config) -> str:
    if isinstance(e, HostKeyMismatchError):
        return f"host key unknown or changed: run `ssh {name}` once as {cfg.executor.owner or 'the owner'} and verify the fingerprint"
    if isinstance(e, BridgeDisabledError):
        return "executor is OFF: probe skipped (`sudo csb on` first)"
    if isinstance(e, ExecutorUnavailableError):
        return f"{e.code}: {e}"
    if isinstance(e, SshError) and not cfg.executor.ssh_auth_sock:
        return (f"{e.code}: {str(e)[:160]}; if the owner key needs a passphrase set executor.ssh_auth_sock "
                f"(the owner's agent) or test with `ssh {name}` as {cfg.executor.owner or 'the owner'}")
    return f"{e.code}: {str(e)[:200]}"


_PLACEHOLDER = re.compile(r"todo|placeholder|changeme|<|>|xxx", re.IGNORECASE)
MAX_CLIENTS_WARN = 20


async def _builtin_checks(env: DoctorEnv) -> list[Check]:
    """auth.provider=builtin: Access fields (audience/team_domain/allowed_emails) are NOT checked (not required)."""
    cfg = env.cfg
    b, host, pr = cfg.auth.builtin, cfg.tunnel.hostname, env.oauth
    out = [Check("auth.builtin.fields", "PASS", "provider=builtin: audience/team_domain/allowed_emails not required")]
    u = urlsplit(f"https://{host}")
    bad_host = not host or _PLACEHOLDER.search(host) or u.netloc != host or u.path or u.username is not None
    out.append(Check("auth.builtin.issuer", "FAIL", f"tunnel.hostname {host!r} is not a bare public hostname") if bad_host
               else Check("auth.builtin.issuer", "PASS", f"issuer https://{host}"))
    uris = b.allowed_redirect_uris
    if not uris and not b.allow_loopback_redirects:
        out.append(Check("auth.builtin.redirects", "FAIL", "allowed_redirect_uris is empty"))
    elif any(not r.startswith("https://") for r in uris):
        out.append(Check("auth.builtin.redirects", "FAIL", "non-https redirect URI in allowed_redirect_uris"))
    else:
        out.append(Check("auth.builtin.redirects", "PASS", f"{len(uris)} allowed redirect URI(s)"))
    if b.allow_loopback_redirects:
        out.append(Check("auth.builtin.loopback", "WARN", "allow_loopback_redirects enabled (testing only)"))
    if b.max_clients > MAX_CLIENTS_WARN:
        out.append(Check("auth.builtin.max_clients", "WARN", f"max_clients {b.max_clients} > {MAX_CLIENTS_WARN}"))
    if pr is None:
        out.append(Check("auth.builtin.probe", "FAIL", "no builtin OAuth probe available"))
        return out

    def probe(name: str, ok: str, fn: Callable[[], Awaitable[list[str]]], level: Status = "FAIL") -> Awaitable[Check]:
        async def run() -> Check:
            return _lines(name, await fn(), ok, level)
        return _safe(name, run)

    async def sync(f: Callable[[], list[str]]) -> list[str]:
        return f()
    out.append(await probe("auth.builtin.totp", "TOTP enrolled, confirmed, 0600, owner ok", partial(sync, pr.totp_problems)))
    out.append(await probe("auth.builtin.store", "oauth store perms ok", partial(sync, pr.store_problems)))
    out.append(await probe("auth.builtin.metadata", "OAuth metadata + 401 challenge served locally", pr.metadata_problems))
    if pr.lockout_problems is not None:
        out.append(await probe("auth.builtin.lockout", "no active lockout", pr.lockout_problems, "WARN"))
    if pr.stale_session_problems is not None:
        out.append(await probe("auth.builtin.sessions", "no sessions near max age", pr.stale_session_problems, "WARN"))
    return out


_EXTRA_STATUS: dict[str, Status] = {"ok": "PASS", "warn": "WARN", "fail": "FAIL"}
SECURITY_WARN = ("LoginLockedOut", "OAuthClientRegistered")


async def _security_events(env: DoctorEnv) -> Check:
    """H6: WARN on lockout/unknown client in window; FAIL on token reuse or audit chain break."""
    rep = await env.audit.verify()
    since = (env.now() if env.now else datetime.now().astimezone()) - timedelta(hours=env.cfg.audit.security_window_h)
    recs = env.audit.recent(("TokenReuseDetected", *SECURITY_WARN), since)
    n: dict[str, int] = {}
    for r in recs:
        n[r.event_type] = n.get(r.event_type, 0) + 1
    txt = ", ".join(f"{k}={v}" for k, v in sorted(n.items()))
    if not rep.ok:
        return Check("security_events", "FAIL", f"audit chain broken at seq {rep.first_bad_seq}" + (f"; {txt}" if txt else ""))
    if n.get("TokenReuseDetected"):
        return Check("security_events", "FAIL", txt)
    if n:
        return Check("security_events", "WARN", txt)
    return Check("security_events", "PASS", f"none in last {env.cfg.audit.security_window_h}h")


async def _audit_segments(env: DoctorEnv) -> Check:
    segs = env.audit.segments()
    bad = [s["path"] for s in segs if s.get("append_only") is False]
    unk = [s["path"] for s in segs if s.get("append_only") is None]
    if bad:
        return Check("audit.append_only", "WARN", f"{len(bad)} segment(s) not append-only: run `sudo csb service harden`")
    if unk:
        return Check("audit.append_only", "WARN", f"append-only unsupported on {len(unk)} segment(s)")
    return Check("audit.append_only", "PASS", f"{len(segs)} segment(s) append-only")


async def run_doctor(env: DoctorEnv) -> list[Check]:
    cfg, out = env.cfg, []

    def add(c: Check) -> None:
        out.append(c)

    add(_lines("config.perms", env.perm_problems(), "permissions ok"))
    add(_lines("config.drift", env.drift(), "generated artefacts match config", "WARN"))
    add(_lines("config.secrets", env.secret_problems(), "state-dir secrets 0600 and service-user owned"))
    add(Check("server.bind", "PASS" if cfg.server.bind_host == "127.0.0.1" else "FAIL", f"bind {cfg.server.bind_host}"))
    if env.running_as_root or cfg.server.service_user == "root":
        add(Check("service.user", "FAIL", "csb must not run as root"))
    else:
        add(Check("service.user", "PASS", f"service user {cfg.server.service_user}"))
    state = env.state
    if state.get("unreadable") or state.get("panic_locked"):
        add(Check("state", "WARN", "panic-locked or unreadable state: bridge refuses to serve"))
    else:
        add(Check("state", "PASS", "enabled" if state.get("enabled") else "disabled"))

    async def cloudflared() -> Check:
        path = env.which(cfg.tunnel.bin)
        if not path:
            return Check("tunnel.cloudflared", "FAIL", f"{cfg.tunnel.bin} not found")
        v = (await env.tunnel.status()).cloudflared_version
        return Check("tunnel.cloudflared", "PASS", f"{path} version {v or 'unknown'}")

    async def creds() -> Check:
        p = cfg.tunnel.credentials_file
        if not p:
            return Check("tunnel.credentials", "WARN", "tunnel.credentials_file not set")
        if env.path_exists(p):
            return Check("tunnel.credentials", "PASS", p)
        return Check("tunnel.credentials", "FAIL", f"{p} missing (state-relative); run `sudo csb setup`")

    async def ingress() -> Check:
        s = await env.tunnel.status()
        enabled = bool(state.get("enabled"))
        if enabled and not (s.process_running and s.ingress_active):
            return Check("tunnel.ingress", "FAIL", f"enabled but running={s.process_running} ingress={s.ingress_active}")
        if not enabled and s.ingress_active:
            return Check("tunnel.ingress", "FAIL", "bridge disabled but ingress still active")
        return Check("tunnel.ingress", "PASS", f"running={s.process_running} ingress={s.ingress_active} conns={s.connections}")

    if cfg.tunnel.provider == "cloudflare":
        add(await _safe("tunnel.cloudflared", cloudflared))
        add(await _safe("tunnel.credentials", creds))
    add(await _safe("tunnel.ingress", ingress))

    for c in await _executor_checks(env):
        add(c)

    async def jwks() -> Check:
        r = await env.jwks_status()
        return Check("auth.jwks", "PASS" if r == "ok" else "FAIL", r)

    async def selftest() -> Check:
        return Check("auth.jwt_selftest", "PASS", await env.jwt_selftest())

    if cfg.auth.provider == "builtin":
        for c in await _builtin_checks(env):
            add(c)
    else:
        add(await _safe("auth.jwks", jwks))
        add(await _safe("auth.jwt_selftest", selftest))

    async def audit() -> Check:
        r = await env.audit.verify()
        return Check("audit.chain", "PASS" if r.ok else "FAIL",
                     f"{r.records} records" if r.ok else f"broken at seq {r.first_bad_seq}")
    add(await _safe("audit.chain", audit))
    add(await _safe("audit.append_only", partial(_audit_segments, env)))
    add(await _safe("security_events", partial(_security_events, env)))
    for fn in env.extra:  # probes of other WPs; a crashing probe is a FAIL, never a crash
        try:
            for n, st, d in await fn():
                add(Check(n, _EXTRA_STATUS.get(st, "FAIL"), d))
        except Exception as e:  # noqa: BLE001
            add(Check("extra", "FAIL", f"{type(e).__name__}: {e}"))

    async def service() -> Check:
        s = await env.service_status()
        return Check("service.state", "PASS" if s.running else "WARN", "running" if s.running else "not running")
    add(await _safe("service.state", service))
    try:
        sock_ok = env.socket_present()
        add(Check("control.socket", "PASS" if sock_ok else "WARN", "present" if sock_ok else "absent (server not running?)"))
    except OSError as e:  # EACCES on the shared dir: report, never crash
        add(Check("control.socket", "WARN", f"not accessible: {e.strerror or e} (check /run/csb is root:<service group> 1770)"))

    for name in sorted(cfg.aliases):
        async def probe(name: str = name) -> Check:
            try:
                r = await env.executor.probe(name)
            except BridgeDisabledError as e:
                return Check(f"ssh.{name}", "WARN", _ssh_hint(name, e, cfg))
            except CsbError as e:
                return Check(f"ssh.{name}", "FAIL", _ssh_hint(name, e, cfg))
            return Check(f"ssh.{name}", "PASS" if r.exit_status == 0 else "FAIL",
                         "ssh true ok" if r.exit_status == 0 else f"probe exit {r.exit_status}: {(r.stderr or r.stdout).strip()[:200]}")
        add(await _safe(f"ssh.{name}", probe))

    if env.prod and cfg.tunnel.provider != "none":
        async def public() -> Check:
            code = await env.http_status(env.public_url)
            if code == 200:
                return Check("public.unauthenticated", "FAIL", "unauthenticated GET returned 200")
            return Check("public.unauthenticated", "PASS", f"unauthenticated GET -> {code}")
        add(await _safe("public.unauthenticated", public))
    return out


def summarize(checks: Sequence[Check], strict: bool = False) -> dict[str, Any]:
    n = {s: sum(1 for c in checks if c.status == s) for s in ("PASS", "WARN", "FAIL")}
    failed = n["FAIL"] + (n["WARN"] if strict else 0)
    return {"pass": n["PASS"], "warn": n["WARN"], "fail": n["FAIL"], "ok": failed == 0}
