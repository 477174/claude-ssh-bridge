"""CLI test harness: FakeRuntime/FakeApp wire the REAL application use cases to tests/fakes (no adapters)."""
from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from csb import application as uc
from csb.application import TargetPayload
from csb.cli.main import app
from csb.cli.runtime import Runtime
from csb.config import drift
from csb.config.loader import validate_semantics
from csb.config.schema import SshCfg
from csb.errors import ConfigError, CsbError, PanicLockedError, SshError, UserAbortError
from csb.ports import SshHostConfig, SshResult
from tests.fakes.ports import (
    FakeAuditSink,
    FakeClock,
    FakeCloudflareApi,
    FakeConfigStore,
    FakeEventBus,
    FakeProcessSupervisor,
    FakeServiceUserManager,
    FakeSshExecutor,
    FakeTargetInstaller,
    FakeTunnelController,
)
from tests.fakes.samples import HOST_FP, HOST_KEY, sample_config

PUB = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPUBKEYPLACEHOLDER csb-bridge"


class Exec(FakeSshExecutor):
    def __init__(self, names: Any) -> None:
        super().__init__(known=tuple(names))
        self.fail_probe: set[str] = set()

    async def probe(self, alias: str) -> SshResult:
        if alias in self.fail_probe:
            raise SshError("probe refused")
        return await super().probe(alias)


class FakeKeys:
    def __init__(self, root: Path) -> None:
        self.p = root / "ssh" / "id_ed25519"
        self.revoked = False

    def _w(self, p: Path) -> str:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("PRIVATE")
        Path(str(p) + ".pub").write_text(PUB + "\n")
        return PUB

    def generate(self, *, force: bool) -> str:
        if self.p.exists() and not force:
            raise ConfigError("bridge key exists; use --force")
        return self._w(self.p)

    def public_key(self) -> str:
        try:
            return Path(str(self.p) + ".pub").read_text().strip()
        except OSError as e:
            raise ConfigError("no public key") from e

    def rotate_stage(self) -> str:
        return self._w(Path(str(self.p) + ".new"))

    def rotate_commit(self) -> None:
        new = Path(str(self.p) + ".new")
        if not new.exists():
            raise ConfigError("no staged key")
        new.replace(self.p)

    def revoke(self) -> None:
        self.revoked = True
        if self.p.exists():
            self.p.replace(Path(str(self.p) + ".revoked"))


class MissingSshResolver:
    """`ssh` binary absent: alias add must fall back to the in-process reader."""
    async def resolve(self, alias: str) -> SshHostConfig:
        raise SshError("ssh binary 'ssh' not found", missing_binary=True)


class FakeApp:
    """Same attribute surface as composition.App, built from real use cases + fakes."""

    def __init__(self, rt: FakeRuntime, confirm: Any) -> None:
        root, self.store = rt.root, rt.store_obj
        self.clock, self.bus = FakeClock(), FakeEventBus()
        self.audit, self.ssh, self.tunnel = rt.audit, rt.exec, rt.tunnel
        self._sup = rt.sup
        self.doctor_extra: list[Any] = []
        cfg = self.store.load()
        host = cfg.tunnel.hostname
        self.state = uc.BridgeStateService(self.store)

        async def cancel(_: str) -> None: ...
        self.bridge = uc.SetBridgeState(store=self.store, clock=self.clock, bus=self.bus, tunnel=self.tunnel,
                                        hostname=host, cancel_pending=cancel)
        self.panic = uc.Panic(store=self.store, clock=self.clock, bus=self.bus, tunnel=self.tunnel, hostname=host,
                              cancel_pending=cancel, revoke_key=rt.keys.revoke, aliases=sorted(cfg.aliases))
        self.status = uc.Status(state=self.state, cache=uc.StatusCache(), metrics=uc.Metrics(), pending=lambda: len(rt.pending),
                                tunnel=self.tunnel, audit=self.audit, audit_head=lambda: "head")

        async def scan(name: str, draft: Any) -> tuple[str, str]:
            return f"{name} {HOST_KEY}", HOST_FP
        self.aliases = uc.AliasAdmin(store=self.store, scan=scan, ssh=self.ssh, validate=validate_semantics,
                                     apply=lambda c: drift.apply(c, root, ingress_enabled=False))
        inst = rt.installer
        self.targets = uc.TargetAdmin(installer=_Confirming(inst, confirm or _refuse, rt), aliases=lambda: set(self.store.load().aliases),
                                      payload=lambda a: TargetPayload("GATE", f"LINE-{a}", "CONF"))
        self.tunnel_admin = uc.TunnelAdmin(cfg=cfg, tunnel=self.tunnel)
        self.keys = uc.KeyAdmin(keys=rt.keys, store=self.store)
        self.config_apply = uc.ConfigApply(apply=lambda dry: drift.apply(cfg, root, ingress_enabled=False, dry_run=dry))

    @property
    def cfg(self) -> Any:
        return self.store.load()

    def service_admin(self, supervisor: str | None = None) -> Any:
        if supervisor == "bogus":
            raise ConfigError("unknown supervisor 'bogus'")
        return uc.ServiceAdmin(supervisor=self._sup, name="csb", unit_text=lambda: "UNIT")


async def _refuse(_: str) -> bool:
    return False


class _Confirming:
    """Mirrors OpenSshTargetInstaller: install/uninstall call confirm(plan) and raise UserAbortError unless True."""

    def __init__(self, inner: FakeTargetInstaller, confirm: Any, rt: FakeRuntime) -> None:
        self.inner, self.confirm, self.rt = inner, confirm, rt

    def plan(self, *a: Any, **k: Any) -> str:
        return self.inner.plan(*a, **k)

    async def install(self, alias: str, *a: Any, **k: Any) -> None:
        ok = await self.confirm("PLAN")
        self.rt.confirm_seen.append(ok)
        if not ok:
            raise UserAbortError("declined")
        await self.inner.install(alias, *a, **k)

    async def uninstall(self, alias: str, **k: Any) -> None:
        if not await self.confirm("PLAN"):
            raise UserAbortError("declined")
        await self.inner.uninstall(alias, **k)

    async def status(self, alias: str, **k: Any) -> Any:
        return await self.inner.status(alias, **k)


class FakeRuntime(Runtime):
    def __init__(self, root: Path, cfg: Any = None, *, with_config: bool = True) -> None:
        self.root = root
        ssh = SshCfg(key_path=str(root / "ssh" / "id_ed25519"), known_hosts_path=str(root / "ssh" / "known_hosts"))
        cfg = cfg or sample_config(ssh=ssh)
        self.store_obj = FakeConfigStore(cfg if with_config else None, root)
        (root / "ssh").mkdir(parents=True, exist_ok=True)
        if with_config:
            self.store_obj.path().write_text("")
            self.store_obj.path().chmod(0o600)
        self.exec, self.audit, self.tunnel = Exec(cfg.aliases), FakeAuditSink(), FakeTunnelController()
        self.sup, self.installer, self.api = FakeProcessSupervisor(root), FakeTargetInstaller(), FakeCloudflareApi()
        self.keys = FakeKeys(root)
        self._exec, self._audit, self._tunnel, self._sup, self._installer = self.exec, self.audit, self.tunnel, self.sup, self.installer
        self.daemon = False
        self.daemon_fail: str | None = None
        self.pending: list[dict[str, Any]] = []
        self.ops: list[tuple[str, Any]] = []
        self.control_calls = self.ops
        self.served: list[tuple[Any, bool, Any]] = []
        self.resolver: Any = MissingSshResolver()
        self.users = FakeServiceUserManager()
        self.user_confirms: list[str] = []
        self.confirm_seen: list[bool] = []
        self.edit_text: str | None = None
        self.api_args: tuple[Any, ...] = ()
        self.http_code, self.jwks, self.selftest_error = 401, "ok", None
        self.oauth_service = lambda app: getattr(app, "oauth", None)  # builtin OAuth seam defaults
        self.oauth_doctor = lambda app: None
        self.service_owner = lambda cfg: None
        self.root_ops = lambda: None
        self.unlocks: list[str] = []

        async def unlock(app: Any, announce: Any, passphrase: str | None = None) -> bool:
            self.unlocks.append(passphrase or "")
            return False
        self.unlock = unlock
        self.built: list[Any] = []
        self.egress: str | None = "198.51.100.7"

    # --- Runtime surface ---
    def store(self, p: Path | None) -> Any:  # type: ignore[override]
        return self.store_obj

    def build(self, config_path: Path | None = None, *, confirm: Any = None) -> FakeApp:  # type: ignore[override]
        a = FakeApp(self, confirm)
        self.built.append(a)
        return a

    async def run_op(self, app_: Any, op: str, args: dict[str, Any] | None = None) -> Any:  # type: ignore[override]
        self.ops.append((op, args))
        if self.daemon and self.daemon_fail:
            raise PanicLockedError("locked")
        if op in ("pending", "approve", "deny"):
            if not self.daemon:
                raise CsbError("server not running; start `csb serve`")
            if op == "pending":
                return self.pending
            hit = [p for p in self.pending if p["approval_id"].startswith(str((args or {})["id"]))]
            if len(hit) != 1:
                from csb.errors import ApprovalNotFoundError
                raise ApprovalNotFoundError("no unique pending approval for prefix")
            return {"approval_id": hit[0]["approval_id"]}
        if op == "on":
            return asdict(await app_.bridge.enable(actor="cli", clear_panic=bool((args or {}).get("clear_panic"))))
        if op == "off":
            return asdict(await app_.bridge.disable(actor="cli"))
        if op == "panic":
            return asdict(await app_.panic.trigger(actor="cli"))
        return {**(await app_.status.get()).as_dict(), "server": "running"}

    def control_socket_path(self, state_dir: Path) -> Path:  # type: ignore[override]
        return self.root / "control.sock"

    async def serve(self, path: Path | None, start_enabled: bool, allowed_uids: Any = None) -> None:  # type: ignore[override]
        self.served.append((path, start_enabled, allowed_uids))

    def ssh_resolver(self, ssh_bin: str) -> Any:  # type: ignore[override]
        return self.resolver

    def service_users(self, confirm: Any) -> Any:  # type: ignore[override]
        self.users._confirm = confirm
        return self.users

    async def egress_ip(self, app_: Any, alias: str) -> str | None:  # type: ignore[override]
        return self.egress

    def keygen(self, path: Path) -> str:  # type: ignore[override]
        return self.keys._w(path)

    def validate_providers(self, cfg: Any) -> None:  # type: ignore[override]
        if getattr(self, "bad_providers", False):
            raise ConfigError("auth.team_domain required")

    def cf_api(self, token: str, account: str | None, dry_run: bool) -> Any:  # type: ignore[override]
        self.api_args = (token, account, dry_run)
        return self.api

    async def http_status(self, url: str) -> int:  # type: ignore[override]
        return self.http_code

    async def jwks_status(self, cfg: Any) -> str:  # type: ignore[override]
        return self.jwks

    async def jwt_selftest(self, cfg: Any) -> str:  # type: ignore[override]
        if self.selftest_error:
            raise RuntimeError(self.selftest_error)
        return "minted+verified"

    def edit(self, path: Path) -> None:  # type: ignore[override]
        if self.edit_text is not None:
            path.write_text(self.edit_text)

    def set_daemon(self, up: bool = True) -> None:
        self.daemon = up
        if up:
            (self.root / "control.sock").write_text("")


class Cli:
    def __init__(self, rt: FakeRuntime) -> None:
        self.rt = self.svc = rt
        self.runner = CliRunner()

    def __call__(self, *args: str, input: str | None = None) -> Any:
        return self.runner.invoke(app, list(args), obj=self.rt, input=input)

    def js(self, *args: str, input: str | None = None) -> tuple[int, dict[str, Any]]:
        r = self("--json", *args, input=input)
        return r.exit_code, json.loads(r.stdout.strip().splitlines()[-1])


@pytest.fixture
def svc(tmp_path: Path) -> FakeRuntime:
    return FakeRuntime(tmp_path)


@pytest.fixture
def cli(svc: FakeRuntime) -> Cli:
    return Cli(svc)


@pytest.fixture(autouse=True)
def _not_root(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("csb.cli.cmd_doctor._is_root", lambda: False)
