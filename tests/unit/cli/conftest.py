"""CLI test harness: FakeRuntime/FakeApp wire the REAL application use cases to tests/fakes (no adapters).
The daemon is simulated by `FakeRuntime.daemon_op` (control socket) running the real use cases; the executor is `tests.fakes.executor.FakeExecutor`."""
from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from csb import application as uc
from csb.cli.main import app
from csb.cli.runtime import Runtime
from csb.config import drift
from csb.config.loader import validate_semantics
from csb.errors import ApprovalNotFoundError, ConfigError, CsbError
from tests.fakes.executor import FakeExecutor
from tests.fakes.ports import (
    FakeAuditSink,
    FakeClock,
    FakeCloudflareApi,
    FakeConfigStore,
    FakeEventBus,
    FakeProcessSupervisor,
    FakeServiceUserManager,
    FakeTunnelController,
)
from tests.fakes.samples import sample_config


class FakeApp:
    """Same attribute surface as composition.App, built from real use cases + fakes."""

    def __init__(self, rt: FakeRuntime) -> None:
        root, self.store = rt.root, rt.store_obj
        self.clock, self.bus = FakeClock(), FakeEventBus()
        self.audit, self.tunnel, self.executor, self.ssh = rt.audit, rt.tunnel, rt.exec, rt.exec
        self._sup = rt.sup
        self.doctor_extra: list[Any] = []
        cfg = self.store.load()
        host = cfg.tunnel.hostname
        self.state = uc.BridgeStateService(self.store)

        async def cancel(_: str) -> None: ...
        self.bridge = uc.SetBridgeState(store=self.store, clock=self.clock, bus=self.bus, tunnel=self.tunnel, hostname=host,
                                        cancel_pending=cancel, executor=self.executor)
        self.panic = uc.Panic(store=self.store, clock=self.clock, bus=self.bus, tunnel=self.tunnel, hostname=host,
                              cancel_pending=cancel, executor=self.executor)
        self.status = uc.Status(state=self.state, cache=uc.StatusCache(), metrics=uc.Metrics(), pending=lambda: len(rt.pending),
                                tunnel=self.tunnel, audit=self.audit, audit_head=lambda: "head", executor=self.executor)
        self.aliases = uc.AliasAdmin(store=self.store, ssh=self.ssh, validate=validate_semantics)
        self.tunnel_admin = uc.TunnelAdmin(cfg=cfg, tunnel=self.tunnel)
        self.config_apply = uc.ConfigApply(apply=lambda dry: drift.apply(cfg, root, ingress_enabled=False, dry_run=dry))

    @property
    def cfg(self) -> Any:
        return self.store.load()

    def service_admin(self, supervisor: str | None = None) -> Any:
        if supervisor == "bogus":
            raise ConfigError("unknown supervisor 'bogus'")
        return uc.ServiceAdmin(supervisor=self._sup, name="csb", unit_text=lambda: "UNIT")


class FakeRuntime(Runtime):
    def __init__(self, root: Path, cfg: Any = None, *, with_config: bool = True) -> None:
        self.root = root
        cfg = cfg or sample_config()
        self.store_obj = FakeConfigStore(cfg if with_config else None, root)
        if with_config:
            self.store_obj.path().write_text("")
            self.store_obj.path().chmod(0o600)
        self.exec = FakeExecutor(tuple(cfg.aliases), on=False)
        self.audit, self.tunnel = FakeAuditSink(), FakeTunnelController()
        self.sup, self.api = FakeProcessSupervisor(root), FakeCloudflareApi()
        self._exec, self._audit, self._tunnel, self._sup = self.exec, self.audit, self.tunnel, self.sup
        self.daemon = True
        self.pending: list[dict[str, Any]] = []
        self.ops: list[tuple[str, Any]] = []
        self.control_calls = self.ops
        self.served: list[tuple[Any, bool, Any]] = []
        self.users = FakeServiceUserManager()
        self.edit_text: str | None = None
        self.api_args: tuple[Any, ...] = ()
        self.http_code, self.jwks, self.selftest_error = 401, "ok", None
        self.unit_stops = 0
        self.unit_stop_error: CsbError | None = None
        self.oauth_service = lambda app: getattr(app, "oauth", None)  # builtin OAuth seam defaults
        self.oauth_doctor = lambda app: None
        self.service_owner = lambda cfg: None
        self.root_ops = lambda: None
        self.built: list[Any] = []
        self._app: FakeApp | None = None

    # --- Runtime surface ---
    def store(self, p: Path | None) -> Any:  # type: ignore[override]
        return self.store_obj

    def build(self, config_path: Path | None = None, *, confirm: Any = None) -> FakeApp:  # type: ignore[override]
        if self._app is None:
            self._app = FakeApp(self)
        self.built.append(self._app)
        return self._app

    def executor(self, cfg: Any) -> Any:  # type: ignore[override]
        return self.exec

    async def stop_executor_units(self) -> None:  # type: ignore[override]
        self.unit_stops += 1
        if self.unit_stop_error:
            raise self.unit_stop_error

    async def daemon_op(self, cfg: Any, store: Any, op: str, args: dict[str, Any] | None = None) -> Any:  # type: ignore[override]
        """The daemon's control socket: real use cases on the shared FakeApp."""
        self.ops.append((op, args))
        if not self.daemon:
            raise CsbError("daemon not reachable: start it (`csb service status`) and retry")
        a = self.build()
        if op == "on":
            return asdict(await a.bridge.enable(actor="cli", clear_panic=bool((args or {}).get("clear_panic"))))
        if op == "off":
            return asdict(await a.bridge.disable(actor="cli"))
        if op == "panic":
            return asdict(await a.panic.trigger(actor="cli", keep_tunnel_credential=bool((args or {}).get("keep_tunnel_credential"))))
        return {**(await a.status.get()).as_dict(), "server": "running"}

    async def run_op(self, app_: Any, op: str, args: dict[str, Any] | None = None) -> Any:  # type: ignore[override]
        self.ops.append((op, args))
        if op in ("pending", "approve", "deny"):
            if not self.daemon:
                raise CsbError("server not running; start `csb serve`")
            if op == "pending":
                return self.pending
            hit = [p for p in self.pending if p["approval_id"].startswith(str((args or {})["id"]))]
            if len(hit) != 1:
                raise ApprovalNotFoundError("no unique pending approval for prefix")
            return {"approval_id": hit[0]["approval_id"]}
        return {**(await app_.status.get()).as_dict(), "server": "running"}

    def control_socket_path(self, state_dir: Path) -> Path:  # type: ignore[override]
        return self.root / "control.sock"

    async def serve(self, path: Path | None, start_enabled: bool, allowed_uids: Any = None) -> None:  # type: ignore[override]
        self.served.append((path, start_enabled, allowed_uids))

    def service_users(self, confirm: Any) -> Any:  # type: ignore[override]
        self.users._confirm = confirm
        return self.users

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
