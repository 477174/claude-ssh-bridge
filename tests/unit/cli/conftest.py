"""CLI test harness: FakeServices implements csb.cli.runtime.Services on top of tests/fakes."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from csb.cli.main import app
from csb.config.schema import SshCfg
from csb.errors import SshError
from csb.ports import SshResult
from tests.fakes.ports import (FakeAuditSink, FakeCloudflareApi, FakeConfigStore, FakeProcessSupervisor,
                               FakeSshExecutor, FakeTargetInstaller, FakeTunnelController)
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

    async def scan_host_key(self, alias: str) -> tuple[str, str]:
        self.known.add(alias)
        return f"{alias} {HOST_KEY}", HOST_FP


class FakeServices:
    def __init__(self, root: Path, cfg: Any = None, *, with_config: bool = True) -> None:
        self.root = root
        ssh = SshCfg(key_path=str(root / "ssh" / "id_ed25519"), known_hosts_path=str(root / "ssh" / "known_hosts"))
        self.cfg = cfg or sample_config(ssh=ssh)
        self.store = FakeConfigStore(self.cfg if with_config else None, root)
        self._exec = Exec(self.cfg.aliases)
        self._audit = FakeAuditSink()
        self._tunnel = FakeTunnelController()
        self._sup = FakeProcessSupervisor(root)
        self._installer = FakeTargetInstaller()
        self._orig_install = self._installer.install
        self._api = FakeCloudflareApi()
        self.daemon: dict[str, Any] | None = None  # None => no daemon; else op handlers state
        self.control_calls: list[tuple[str, Any]] = []
        self.pending: list[dict[str, Any]] = []
        self.served: list[bool] = []
        self.edit_text: str | None = None
        self.confirm_seen: list[bool] = []
        self.ssh_g: dict[str, str] = {"hostname": "h.example.com", "user": "deploy", "port": "22", "proxyjump": "none"}
        self.http_code = 401
        self.jwks = "ok"
        self.selftest_error: str | None = None
        self.user: str | None = "csb"
        (root / "ssh").mkdir(parents=True, exist_ok=True)
        if with_config:
            self.store.path().write_text("")
            self.store.path().chmod(0o600)

    # ---- Services ----
    def executor(self, cfg: Any) -> Any:
        self._exec.known |= set(cfg.aliases)
        return self._exec

    def installer(self, cfg: Any, confirm: Any) -> Any:
        inst = self._installer
        orig = self._orig_install

        async def install(*a: Any, **k: Any) -> None:
            from csb.errors import UserAbortError
            ok = await confirm("PLAN")
            self.confirm_seen.append(ok)
            if not ok:
                raise UserAbortError("declined")
            await orig(*a, **k)
        inst.install = install  # type: ignore[method-assign]
        return inst

    def audit(self, cfg: Any) -> Any: return self._audit
    def tunnel(self, cfg: Any) -> Any: return self._tunnel
    def cf_api(self, token: str, account_id: str | None, *, dry_run: bool) -> Any:
        self.api_args = (token, account_id, dry_run)
        return self._api
    def supervisor(self, kind: str) -> Any: return self._sup
    def default_supervisor(self) -> str: return "systemd_user"
    def exec_path(self) -> str: return "/usr/bin/csb"
    def control_socket_path(self) -> Path: return self.root / "control.sock"
    def validate_auth(self, cfg: Any) -> None: pass

    async def control(self, op: str, args: Any = None) -> dict[str, Any] | None:
        self.control_calls.append((op, args))
        if self.daemon is None:
            return None
        if op == "pending":
            return {"ok": True, "data": self.pending}
        if op in ("approve", "deny"):
            hit = [p for p in self.pending if p["approval_id"].startswith(args["id"])]
            if not hit:
                return {"ok": False, "error": {"code": "approval_not_found", "message": "none"}}
            return {"ok": True, "data": {"approval_id": hit[0]["approval_id"]}}
        if op == "panic" and self.daemon.get("fail"):
            return {"ok": False, "error": {"code": "panic_locked", "message": "locked"}}
        if op == "status":
            return {"ok": True, "data": {"enabled": True, "pending": len(self.pending)}}
        return {"ok": True, "data": {"op": op}}

    async def ssh_effective(self, alias: str) -> dict[str, str]: return self.ssh_g
    async def keygen(self, path: Path, *, force: bool) -> str:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("PRIVATE")
        path.chmod(0o600)
        path.with_name(path.name + ".pub").write_text(PUB + "\n")
        return PUB
    async def egress_ip(self) -> str: return "198.51.100.7"
    async def http_status(self, url: str, timeout_s: float = 5.0) -> int: return self.http_code
    async def binary_version(self, binary: str) -> str | None: return "2024.1.0"
    async def jwks_status(self, cfg: Any) -> str: return self.jwks
    async def jwt_selftest(self, cfg: Any) -> str:
        if self.selftest_error:
            raise RuntimeError(self.selftest_error)
        return "minted+verified"
    async def ensure_service_user(self, name: str) -> str | None: return self.user
    async def edit_file(self, path: Path) -> None:
        if self.edit_text is not None:
            path.write_text(self.edit_text)
    async def serve(self, cfg: Any, *, start_enabled: bool) -> None: self.served.append(start_enabled)


@pytest.fixture
def svc(tmp_path: Path) -> FakeServices:
    return FakeServices(tmp_path)


class Cli:
    def __init__(self, svc: FakeServices) -> None:
        self.svc, self.runner = svc, CliRunner()

    def __call__(self, *args: str, input: str | None = None) -> Any:
        return self.runner.invoke(app, list(args), obj=self.svc, input=input)

    def js(self, *args: str, input: str | None = None) -> tuple[int, dict[str, Any]]:
        r = self("--json", *args, input=input)
        return r.exit_code, json.loads(r.stdout.strip().splitlines()[-1])


@pytest.fixture
def cli(svc: FakeServices) -> Cli:
    return Cli(svc)


@pytest.fixture(autouse=True)
def _not_root(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("csb.cli.cmd_doctor._is_root", lambda: False)
