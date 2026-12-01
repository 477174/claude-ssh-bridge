"""Fakes honouring the documented contract of each port in csb.ports."""
from __future__ import annotations

import asyncio
import hashlib
import json
import re
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from csb.errors import (
    AccessDeniedError,
    ConfigError,
    CsbError,
    HostKeyMismatchError,
    InsecurePermissionsError,
    InvalidTokenError,
    SshError,
    SshTimeoutError,
    UserAbortError,
)
from csb.events import Event
from csb.ports import (
    AccessClaims,
    ApprovalDecision,
    ApprovalRequest,
    AuditRecord,
    AuditVerifyReport,
    Handler,
    Notification,
    ProcessStatus,
    SshHostConfig,
    SshRequest,
    SshResult,
    TunnelStatus,
)
from tests.fakes.samples import T0


class FakeClock:
    """Deterministic clock; sleep() advances virtual time instantly."""

    def __init__(self, start: datetime = T0) -> None:
        self._now, self._mono = start, 1000.0

    def now(self) -> datetime:
        return self._now

    def monotonic(self) -> float:
        return self._mono

    async def sleep(self, seconds: float) -> None:
        self.advance(max(0.0, seconds))
        await asyncio.sleep(0)

    def advance(self, seconds: float) -> None:
        self._now += timedelta(seconds=seconds)
        self._mono += seconds


class FakeSshExecutor:
    """Mini interpreter: echo, true/false, sleep N, `sh -c '... head -c N ...'`; scriptable via `results`."""

    def __init__(self, known: Sequence[str] = ("web-1",), hostkey_mismatch: Sequence[str] = ("web-badkey",)) -> None:
        self.known = set(known) | set(hostkey_mismatch)
        self.hostkey_mismatch = set(hostkey_mismatch)
        self.results: dict[tuple[str, ...], SshResult] = {}
        self.calls: list[SshRequest] = []

    def _check(self, alias: str) -> None:
        if alias not in self.known:
            raise SshError(f"unknown alias {alias}")
        if alias in self.hostkey_mismatch:
            raise HostKeyMismatchError(alias)

    async def run(self, req: SshRequest) -> SshResult:
        self._check(req.alias)
        if not req.argv:
            raise SshError("empty argv")
        self.calls.append(req)
        if req.argv in self.results:
            return self.results[req.argv]
        out, code = "", 0
        a = req.argv
        if a[0] == "echo":
            out = " ".join(a[1:]) + "\n"
        elif a[0] == "false":
            code = 1
        elif a[0] == "sleep" and float(a[1]) > req.timeout_s:
            raise SshTimeoutError("timeout")
        elif a[:2] == ("sh", "-c") and (m := re.search(r"head -c (\d+)", a[2])):
            out = "x" * int(m.group(1))
        elif a[0] not in ("true", "sleep"):
            code = 127
        raw = out.encode()
        trunc = len(raw) > req.max_output_bytes
        if trunc:
            out = raw[: req.max_output_bytes].decode(errors="ignore")
        return SshResult(code, out, "", trunc, 1)

    async def probe(self, alias: str) -> SshResult:
        self._check(alias)
        return SshResult(0, "csb-gate ok 1\n", "", False, 1)

    async def scan_host_key(self, alias: str) -> tuple[str, str]:
        if alias not in self.known:
            raise SshError(f"unknown alias {alias}")
        return (f"{alias} ssh-ed25519 AAAAFAKE", "SHA256:" + hashlib.sha256(alias.encode()).hexdigest()[:43])


class FakeApprovalChannel:
    """Scripted channel. decide() resolves a waiting request(); verdict_default used if scripted."""

    def __init__(self, name: str = "fake", clock: FakeClock | None = None, unavailable: bool = False) -> None:
        self.name, self.clock, self.unavailable = name, clock or FakeClock(), unavailable
        self._futs: dict[str, asyncio.Future[ApprovalDecision]] = {}
        self.cancelled: list[str] = []
        self.requests: list[ApprovalRequest] = []

    async def request(self, req: ApprovalRequest) -> ApprovalDecision:
        self.requests.append(req)
        if self.unavailable:
            return ApprovalDecision(req.approval_id, req.request_hash, "unavailable", self.name, "")
        remaining = (req.expires_at - self.clock.now()).total_seconds()
        if remaining <= 0:
            return ApprovalDecision(req.approval_id, req.request_hash, "expired", self.name, "")
        fut: asyncio.Future[ApprovalDecision] = asyncio.get_running_loop().create_future()
        self._futs[req.approval_id] = fut
        try:
            return await asyncio.wait_for(fut, timeout=remaining)
        except TimeoutError:
            return ApprovalDecision(req.approval_id, req.request_hash, "expired", self.name, "")
        except asyncio.CancelledError:
            return ApprovalDecision(req.approval_id, req.request_hash, "expired", self.name, "")
        finally:
            self._futs.pop(req.approval_id, None)

    async def decide(self, approval_id: str, verdict: str, approver: str = "me@example.com") -> None:
        for _ in range(100):
            if approval_id in self._futs:
                break
            await asyncio.sleep(0)
        req = next(r for r in self.requests if r.approval_id == approval_id)
        self._futs[approval_id].set_result(
            ApprovalDecision(approval_id, req.request_hash, verdict, self.name, approver))  # type: ignore[arg-type]

    async def cancel(self, approval_id: str) -> None:
        self.cancelled.append(approval_id)
        fut = self._futs.get(approval_id)
        if fut and not fut.done():
            fut.cancel()


class FakeAuditSink:
    def __init__(self, clock: FakeClock | None = None, fail: bool = False) -> None:
        from csb.domain.audit_chain import GENESIS
        self._genesis, self.clock, self.fail = GENESIS, clock or FakeClock(), fail
        self.records: list[AuditRecord] = []

    async def append(self, event_type: str, payload: Mapping[str, Any]) -> AuditRecord:
        from csb.domain.audit_chain import compute_hash
        if self.fail:
            raise OSError("audit write failed")
        prev = self.records[-1].hash if self.records else self._genesis
        seq, ts = len(self.records) + 1, self.clock.now()
        rec = AuditRecord(seq, ts, event_type, dict(payload), prev, compute_hash(prev, seq, ts, event_type, payload))
        self.records.append(rec)
        return rec

    async def verify(self) -> AuditVerifyReport:
        from csb.domain.audit_chain import verify_chain
        return verify_chain(self.records)

    def tail(self, n: int) -> Sequence[AuditRecord]:
        return tuple(self.records[-n:]) if n > 0 else ()

    def segments(self) -> Sequence[Mapping[str, Any]]:
        return [{"path": "audit.jsonl", "append_only": False, "active": True}]

    def recent(self, event_types: Sequence[str], since: datetime) -> Sequence[AuditRecord]:
        want = set(event_types)
        return [r for r in self.records if r.event_type in want and r.ts >= since]

    def tamper(self) -> None:
        r = self.records[0]
        self.records[0] = replace(r, payload={**r.payload, "tampered": True})


class FakeTunnelController:
    provider = "fake"

    def __init__(self) -> None:
        self.running, self.ingress = False, True
        self.setups: list[tuple[str, str, int]] = []

    async def status(self) -> TunnelStatus:
        return TunnelStatus("fake-1.0", self.running, self.ingress and self.running, 4 if self.running else 0)

    async def start(self) -> None:
        self.running = True

    async def stop(self) -> None:
        self.running = False

    async def disable_ingress(self, hostname: str) -> None:
        self.ingress = False

    async def enable_ingress(self, hostname: str) -> None:
        self.ingress = True

    async def setup(self, tunnel_name: str, hostname: str, local_port: int) -> None:
        self.setups.append((tunnel_name, hostname, local_port))


class FakeAccessVerifier:
    """Real RS256 verification against a local keypair (tests.fakes.idp.FakeIdp). Fails closed if JWKS 'down'."""
    provider = "fake"

    def __init__(self, idp: Any, audience: str, issuer: str, allowed_emails: Sequence[str]) -> None:
        self.idp, self.audience, self.issuer, self.allowed = idp, audience, issuer, tuple(allowed_emails)
        self.jwks_down = False

    async def verify(self, jwt: str) -> AccessClaims:
        import jwt as pyjwt
        if self.jwks_down:
            raise AccessDeniedError("jwks unreachable")
        try:
            hdr = pyjwt.get_unverified_header(jwt)
            if hdr.get("alg") != "RS256":
                raise InvalidTokenError("alg")
            c = pyjwt.decode(jwt, self.idp.public_key, algorithms=["RS256"], audience=self.audience,
                             issuer=self.issuer, leeway=0, options={"require": ["exp", "iss", "aud"]})
        except InvalidTokenError:
            raise
        except pyjwt.PyJWTError as e:
            raise InvalidTokenError(str(e)) from e
        email = c.get("email", "")
        if email not in self.allowed:
            raise AccessDeniedError("email not allowed")
        aud = c["aud"] if isinstance(c["aud"], list) else [c["aud"]]
        return AccessClaims(email, str(c.get("sub", email)), tuple(aud), c["iss"],
                            datetime.fromtimestamp(c["exp"], UTC))


class FakeConfigStore:
    """In-memory store; `insecure=True` makes load() refuse like the real one."""

    def __init__(self, cfg: Any, root: Path) -> None:
        self._cfg, self._root = cfg, root
        self._state: dict[str, Any] = {}
        self.insecure = False

    def load(self) -> Any:
        if self.insecure:
            raise InsecurePermissionsError("config too open")
        if self._cfg is None:
            raise ConfigError("no config")
        return self._cfg

    def save(self, cfg: Any) -> None:
        self._cfg = cfg

    def path(self) -> Path:
        return self._root / "config.toml"

    def state_dir(self) -> Path:
        return self._root

    def read_state(self) -> Mapping[str, Any]:
        return json.loads(json.dumps(self._state))

    def write_state(self, state: Mapping[str, Any]) -> None:
        self._state = dict(state)


class FakeNotifier:
    def __init__(self, name: str = "fake") -> None:
        self.name = name
        self.sent: list[Notification] = []

    async def notify(self, n: Notification) -> None:
        self.sent.append(n)


class FakeProcessSupervisor:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.units: dict[str, Path] = {}
        self.running: set[str] = set()

    def install(self, name: str, unit_text: str) -> Path:
        p = self.root / f"{name}.unit"
        p.write_text(unit_text)
        self.units[name] = p
        return p

    def uninstall(self, name: str) -> None:
        self.running.discard(name)
        p = self.units.pop(name, None)
        if p:
            p.unlink(missing_ok=True)

    async def start(self, name: str) -> None:
        if name not in self.units:
            raise KeyError(name)
        self.running.add(name)

    async def stop(self, name: str) -> None:
        self.running.discard(name)

    async def status(self, name: str) -> ProcessStatus:
        r = name in self.running
        return ProcessStatus(name, r, 4242 if r else None)


class FakeEventBus:
    """Isolating bus: handler failure is recorded, never propagated."""

    def __init__(self) -> None:
        self.handlers: dict[type[Event], list[Handler]] = {}
        self.published: list[Event] = []
        self.errors: list[BaseException] = []

    def subscribe(self, event_type: type[Event], handler: Handler) -> None:
        self.handlers.setdefault(event_type, []).append(handler)

    async def publish(self, event: Event) -> None:
        self.published.append(event)
        for h in list(self.handlers.get(type(event), [])):
            try:
                await h(event)
            except Exception as e:  # noqa: BLE001 - isolation is the contract
                self.errors.append(e)


class FakeCloudflareApi:
    def __init__(self) -> None:
        self.apps: dict[str, dict[str, Any]] = {}
        self.portals: dict[str, str] = {}

    async def ensure_access_app(self, hostname: str, emails: Sequence[str], require_mfa: bool) -> str:
        app = self.apps.setdefault(hostname, {"aud": "aud-" + hashlib.sha256(hostname.encode()).hexdigest()[:12]})
        app.update(emails=tuple(emails), mfa=require_mfa)
        return app["aud"]

    async def ensure_mcp_portal(self, hostname: str, redirect_uri: str) -> None:
        self.portals[hostname] = redirect_uri

    async def get_aud_and_team(self, hostname: str) -> tuple[str, str]:
        if hostname not in self.apps:
            raise KeyError(hostname)
        return self.apps[hostname]["aud"], "myteam.cloudflareaccess.com"

    async def check_policy(self, hostname: str) -> Mapping[str, Any]:
        a = self.apps.get(hostname)
        return {"exists": a is not None, "emails": a["emails"] if a else (), "mfa": bool(a and a["mfa"])}


class FakeTargetInstaller:
    def __init__(self) -> None:
        self.installed: dict[str, dict[str, str]] = {}
        self.ticket_keys: dict[str, str] = {}
        self.pruned: list[tuple[str, int, bool]] = []

    def plan(self, alias: str, gate_script: str, authorized_line: str, gate_conf: str, *, via_user_ssh: str,
             ticket_key: str | None = None) -> str:
        return f"via {via_user_ssh}: install gate + gate.conf + key line for {alias}"

    async def install(self, alias: str, gate_script: str, authorized_line: str, gate_conf: str, *, via_user_ssh: str,
                      ticket_key: str | None = None) -> None:
        self.installed[alias] = {"gate": gate_script, "line": authorized_line, "conf": gate_conf}
        if ticket_key:
            self.ticket_keys[alias] = ticket_key

    async def rotate_ticket_key(self, alias: str, ticket_key: str, *, via_user_ssh: str) -> None:
        self.ticket_keys[alias] = ticket_key

    async def prune_backups(self, alias: str, keep: int, *, via_user_ssh: str, dry_run: bool = False) -> Sequence[str]:
        self.pruned.append((alias, keep, dry_run))
        return []

    async def uninstall(self, alias: str, *, via_user_ssh: str) -> None:
        self.installed.pop(alias, None)

    async def status(self, alias: str, *, via_user_ssh: str) -> Mapping[str, Any]:
        return {"installed": alias in self.installed, "ticket_key": alias in self.ticket_keys}


class FakeSshConfigResolver:
    """`ssh -G` semantics: unknown aliases resolve to hostname=alias, port 22 (no error)."""
    def __init__(self, table: Mapping[str, SshHostConfig] | None = None) -> None:
        self.table = dict(table or {})

    async def resolve(self, alias: str) -> SshHostConfig:
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", alias) or alias.startswith("-"):
            raise SshError(f"invalid alias {alias!r}")
        return self.table.get(alias) or SshHostConfig(hostname=alias, user=None, port=22, proxy_jump=None, identity_files=())


class FakeServiceUserManager:
    def __init__(self, confirm: Callable[[str], Awaitable[bool]] | None = None, existing: Sequence[str] = ()) -> None:
        self._confirm, self.users, self.created = confirm, set(existing), []

    def exists(self, name: str) -> bool:
        return name in self.users

    def plan_create(self, name: str) -> str:
        return f"create service user {name}"

    async def create(self, name: str) -> None:
        if self._confirm is None or not await self._confirm(self.plan_create(name)):
            raise UserAbortError("service user creation declined")
        if name in self.users:
            raise CsbError(f"user {name} exists")
        self.users.add(name)
        self.created.append(name)


ALL_FAKES = {
    "Clock": FakeClock, "SshExecutor": FakeSshExecutor, "ApprovalChannel": FakeApprovalChannel,
    "AuditSink": FakeAuditSink, "TunnelController": FakeTunnelController, "AccessVerifier": FakeAccessVerifier,
    "ConfigStore": FakeConfigStore, "Notifier": FakeNotifier, "ProcessSupervisor": FakeProcessSupervisor,
    "EventBus": FakeEventBus, "CloudflareApi": FakeCloudflareApi, "TargetInstaller": FakeTargetInstaller,
    "SshConfigResolver": FakeSshConfigResolver, "ServiceUserManager": FakeServiceUserManager,
}
