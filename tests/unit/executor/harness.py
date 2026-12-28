"""Shared executor test harness: real unix socket + real Executor + real ssh_runner + fake ssh script. Peer uid is injected (single seam)."""
from __future__ import annotations

import asyncio
import json
import os
import stat
import tempfile
from pathlib import Path

from csb.adapters.executor_server import Executor
from csb.adapters.ssh_runner import run_ssh
from csb.domain import exec_wire as w
from tests.contract._fake_ssh import calls, make_fake_ssh, set_mode

SVC, OWNER, OTHER, ROOT = 1111, 2222, 3333, 0
UIDS = {"svc": SVC, "owner": OWNER}


class Env:
    def __init__(self, tmp: Path, *, mode: str = "echo", aliases: tuple[str, ...] = ("web", "db"), max_timeout_s: int = 600,
                 max_output_bytes: int = 8388608, max_concurrent: int = 4, auth_sock: str | None = None) -> None:
        self.tmp = tmp
        self.sock_dir = Path(tempfile.mkdtemp(prefix="csbx"))  # short path: AF_UNIX limit
        self.ssh_dir = tmp / "bin"
        self.ssh_dir.mkdir()
        self.ssh = make_fake_ssh(self.ssh_dir, mode)
        self.cfg_dir = tmp / "etc"
        self.cfg_dir.mkdir()
        self.cfg_dir.chmod(0o755)
        self.cfg = self.cfg_dir / "config.toml"
        self.pointer = self.cfg_dir / "config-path"
        self.state = tmp / "state" / "state.json"
        self.audit = tmp / "log" / "executor.jsonl"
        self.peer = SVC
        self.boot = "boot-A"
        self.trusted = os.getuid()
        al = "".join(f'[aliases.{a}]\n' for a in aliases)
        sock = f'ssh_auth_sock = "{auth_sock}"\n' if auth_sock else ""
        self.cfg.write_text(
            f'schema_version = 2\n[server]\nservice_user = "svc"\n[executor]\nowner = "owner"\nmax_timeout_s = {max_timeout_s}\n'
            f'max_output_bytes = {max_output_bytes}\nmax_concurrent = {max_concurrent}\n{sock}'
            f'[auth]\nprovider = "builtin"\n[tunnel]\nprovider = "none"\nhostname = "t.example.com"\n'
            f'[ssh]\nssh_bin = "{self.ssh}"\nconnect_timeout_s = 7\n{al}')
        self.cfg.chmod(0o644)
        self.pointer.write_text(str(self.cfg))
        self.pointer.chmod(0o644)
        self.sock_path = str(self.sock_dir / "x.sock")
        self.runs: list[dict] = []

        async def runner(argv, **kw):
            self.runs.append({"argv": list(argv), **kw})
            return await run_ssh(argv, **kw)

        self.ex = Executor(pointer=self.pointer, state_path=self.state, audit_path=self.audit, runner=runner,
                           trusted_uid=self.trusted, peer_uid_fn=lambda _s: self.peer, uid_of=UIDS.get,
                           environ={"PATH": "/usr/bin:/bin", "HOME": str(tmp), "SECRET_ENV": "leak"}, boot_id=lambda: self.boot)
        self.server: asyncio.AbstractServer | None = None

    async def start(self) -> Env:
        self.server = await asyncio.start_unix_server(self.ex.handle, path=self.sock_path)
        return self

    async def stop(self) -> None:
        if self.server:
            self.server.close()
            await self.server.wait_closed()

    def set_ssh_mode(self, mode: str) -> None:
        set_mode(self.ssh_dir, mode)

    def ssh_calls(self) -> list[dict]:
        return calls(self.ssh_dir)

    def turn_on(self) -> None:
        self.ex.write_state(True)

    def audit_lines(self) -> list[dict]:
        return [json.loads(x) for x in self.audit.read_text().splitlines()] if self.audit.exists() else []

    def audit_text(self) -> str:
        return self.audit.read_text() if self.audit.exists() else ""

    async def raw(self, data: bytes, *, read: bool = True) -> bytes:
        r, wr = await asyncio.open_unix_connection(self.sock_path)
        try:
            wr.write(data)
            await wr.drain()
            return await asyncio.wait_for(r.read(), 10) if read else b""
        except (BrokenPipeError, ConnectionResetError):  # server closed with our request unread: no reply bytes were sent
            return b""
        finally:
            wr.close()

    async def call(self, req: dict, *, peer: int | None = None) -> dict | None:
        if peer is not None:
            self.peer = peer
        out = await self.raw(w.encode_frame(req))
        if not out:
            return None
        (n,) = w.HEADER.unpack(out[:4])
        assert len(out) == 4 + n
        return json.loads(out[4:])

    def exec_req(self, argv=("echo", "hi"), alias="web", **kw) -> dict:
        return {"v": 1, "op": "exec", "alias": alias, "argv": list(argv), "timeout_s": kw.get("timeout_s", 30),
                "max_output_bytes": kw.get("max_output_bytes", 4096)}


def mode_of(p: Path) -> int:
    return stat.S_IMODE(p.stat().st_mode)
