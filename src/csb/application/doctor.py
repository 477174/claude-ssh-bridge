"""Doctor: read-only health checks. Pure evaluation over injected probes + ports (no adapters, no writes)."""
from __future__ import annotations

import re
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from functools import partial
from typing import Any, Literal
from urllib.parse import urlsplit

from csb.config.schema import AliasCfg, Config
from csb.domain.egress import egress_allowed
from csb.errors import CsbError
from csb.ports import AuditSink, ProcessStatus, SshExecutor, TunnelController

Status = Literal["PASS", "WARN", "FAIL"]
GATE_OK = "csb-gate ok"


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
    tunnel: TunnelController
    audit: AuditSink
    service_status: Callable[[], Awaitable[ProcessStatus]]
    which: Callable[[str], str | None]  # executable lookup (PATH)
    jwks_status: Callable[[], Awaitable[str]]  # "ok" or failure text
    jwt_selftest: Callable[[], Awaitable[str]]  # raises on failure
    egress_ip: Callable[[str], Awaitable[str | None]]  # per alias
    http_status: Callable[[str], Awaitable[int]]
    perm_problems: Callable[[], list[str]]
    drift: Callable[[], list[str]]
    hostkey_problems: Callable[[], list[str]]
    path_exists: Callable[[str], bool]
    socket_present: Callable[[], bool]
    public_url: str
    running_as_root: bool = False
    prod: bool = False
    oauth: OAuthProbe | None = None  # set for auth.provider=builtin
    extra: Sequence[Callable[[], Awaitable[Sequence[tuple[str, str, str]]]]] = ()  # DoctorCheck=(name, "ok"|"warn"|"fail", detail); WPs A/D/E/K (gate, tunnel, service, vault probes)
    now: Callable[[], datetime] | None = None  # security_events window anchor (clock.now)
    pending_consents: Callable[[], int] | None = None


async def _safe(name: str, fn: Callable[[], Awaitable[Check]]) -> Check:
    try:
        return await fn()
    except CsbError as e:
        return Check(name, "FAIL", f"{e.code}: {e}")
    except Exception as e:  # noqa: BLE001 - a broken probe is a FAIL, never a crash
        return Check(name, "FAIL", f"{type(e).__name__}: {e}")


def _lines(name: str, bad: Sequence[str], ok: str, level: Status = "FAIL") -> Check:
    return Check(name, level, "; ".join(bad)) if bad else Check(name, "PASS", ok)


async def _egress(env: DoctorEnv, name: str, a: AliasCfg) -> Check:
    if a.allow_any_source:
        return Check(f"egress.{name}", "WARN", "allow_any_source: key has no from=")
    if not a.egress_cidrs:
        return Check(f"egress.{name}", "FAIL", "no egress_cidrs and allow_any_source false")
    ip = await env.egress_ip(name)
    if ip is None:
        return Check(f"egress.{name}", "WARN", "cannot determine current egress IP")
    if egress_allowed(ip, a.egress_cidrs, a.allow_any_source):
        return Check(f"egress.{name}", "PASS", f"{ip} within from=")
    return Check(f"egress.{name}", "FAIL", f"egress {ip} not in {', '.join(a.egress_cidrs)}; run `csb target refresh-source {name}`")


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
SECURITY_WARN = ("LoginLockedOut", "InlineApprovalIgnored", "OAuthClientRegistered", "UnlockFailed")


async def _security_events(env: DoctorEnv) -> Check:
    """H6: WARN on lockout/ignored-inline/unknown client/failed unlock/pending consent in window; FAIL on token reuse or audit chain break."""
    rep = await env.audit.verify()
    since = (env.now() if env.now else datetime.now().astimezone()) - timedelta(hours=env.cfg.audit.security_window_h)
    recs = env.audit.recent(("TokenReuseDetected", *SECURITY_WARN), since)
    n: dict[str, int] = {}
    for r in recs:
        n[r.event_type] = n.get(r.event_type, 0) + 1
    pc = env.pending_consents() if env.pending_consents else 0
    txt = ", ".join(f"{k}={v}" for k, v in sorted(n.items())) + (f", pending_consents={pc}" if pc else "")
    if not rep.ok:
        return Check("security_events", "FAIL", f"audit chain broken at seq {rep.first_bad_seq}" + (f"; {txt}" if txt else ""))
    if n.get("TokenReuseDetected"):
        return Check("security_events", "FAIL", txt)
    if n or pc:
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
    add(_lines("config.host_keys", env.hostkey_problems(), "pinned host keys match fingerprints"))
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
        if env.path_exists(f"{cfg.vault.dir}/tunnel_credential.enc"):  # `secrets encrypt` / first `csb on` moved it into the vault and shredded the file
            return Check("tunnel.credentials", "PASS", "in the vault")
        return Check("tunnel.credentials", "FAIL", p)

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
    add(Check("control.socket", "PASS" if env.socket_present() else "WARN",
              "present" if env.socket_present() else "absent (server not running?)"))

    for name, a in sorted(cfg.aliases.items()):
        async def probe(name: str = name) -> Check:
            r = await env.executor.probe(name)
            ok = r.exit_status == 0 and GATE_OK in r.stdout
            return Check(f"ssh.{name}", "PASS" if ok else "FAIL",
                         r.stdout.strip() if ok else f"probe failed: {(r.stderr or r.stdout).strip()[:200]}")
        add(await _safe(f"ssh.{name}", probe))
        add(await _safe(f"egress.{name}", partial(_egress, env, name, a)))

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
