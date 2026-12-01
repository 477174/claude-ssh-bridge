"""Executor fakes. `FakeExecutor`: in-process SshExecutor + ExecutorControl honouring the ON/OFF + allowlist contract (Amendment 13).
`FakeExecutorServer`: a real AF_UNIX server speaking wire v1 (framing per CONTRACT-AMENDMENT-13 §2) for ExecutorClient contract tests."""
from __future__ import annotations

import asyncio
import json
import struct
from collections.abc import Callable, Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

from csb.errors import (
    AccessDeniedError,
    AliasNotAllowedError,
    BridgeDisabledError,
    CsbError,
    ExecutorUnavailableError,
)
from csb.ports import ExecutorStatus, SshRequest, SshResult
from tests.fakes.ports import FakeSshExecutor
from tests.fakes.samples import T0


class FakeExecutor:
    """SshExecutor + ExecutorControl. OFF => BridgeDisabledError; alias outside the allowlist => AliasNotAllowedError;
    `owner=False` models the service uid (set_on(True) => AccessDeniedError); `down=True` => ExecutorUnavailableError everywhere."""

    def __init__(self, aliases: Sequence[str] = ("web-1", "prod-db"), *, on: bool = False, owner: bool = True) -> None:
        self.aliases, self.on, self.owner, self.down = tuple(aliases), on, owner, False
        self.ssh = FakeSshExecutor(known=aliases, hostkey_mismatch=())
        self.set_on_calls: list[tuple[bool, str]] = []
        self.since: datetime | None = T0 if on else None

    def _gate(self, alias: str) -> None:
        if self.down:
            raise ExecutorUnavailableError("fake executor down")
        if not self.on:
            raise BridgeDisabledError("executor is OFF")
        if alias not in self.aliases:
            raise AliasNotAllowedError(alias)

    @property
    def calls(self) -> list[SshRequest]:
        return self.ssh.calls

    @property
    def results(self) -> dict[tuple[str, ...], SshResult]:
        return self.ssh.results

    async def run(self, req: SshRequest) -> SshResult:
        self._gate(req.alias)
        return await self.ssh.run(req)

    async def probe(self, alias: str) -> SshResult:
        self._gate(alias)
        return await self.ssh.probe(alias)

    async def status(self) -> ExecutorStatus:
        if self.down:
            raise ExecutorUnavailableError("fake executor down")
        return ExecutorStatus(self.on, self.since, self.aliases, 0)

    async def set_on(self, on: bool, *, reason: str) -> None:
        if self.down:
            raise ExecutorUnavailableError("fake executor down")
        if on and not self.owner:
            raise AccessDeniedError("peer not permitted")
        self.set_on_calls.append((on, reason))
        self.on = on
        self.since = T0 if on else None


Handler = Callable[[dict[str, Any]], dict[str, Any]]


def frame(obj: Any) -> bytes:
    b = json.dumps(obj).encode()
    return struct.pack(">I", len(b)) + b


class FakeExecutorServer:
    """One framed request per connection. `handler(req) -> reply dict`; `raw` (bytes) overrides the reply to test protocol errors."""

    def __init__(self, path: Path, handler: Handler | None = None) -> None:
        self.path, self.handler, self.requests = path, handler or self._default, []
        self.raw: bytes | None = None
        self._srv: asyncio.AbstractServer | None = None

    @staticmethod
    def _default(req: dict[str, Any]) -> dict[str, Any]:
        if req["op"] in ("exec", "probe"):
            return {"ok": True, "exit_status": 0, "stdout": "hi\n", "stderr": "", "truncated": False, "duration_ms": 3}
        if req["op"] == "status":
            return {"ok": True, "on": True, "since": T0.isoformat(), "aliases": ["web-1"], "inflight": 0}
        return {"ok": True}

    async def _serve(self, r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        try:
            (n,) = struct.unpack(">I", await r.readexactly(4))
            req = json.loads(await r.readexactly(n))
            self.requests.append(req)
            w.write(self.raw if self.raw is not None else frame(self.handler(req)))
            await w.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            w.close()

    async def __aenter__(self) -> FakeExecutorServer:
        self._srv = await asyncio.start_unix_server(self._serve, path=str(self.path))
        return self

    async def __aexit__(self, *exc: object) -> None:
        assert self._srv is not None
        self._srv.close()
        await self._srv.wait_closed()


def err(code: str, message: str = "x") -> dict[str, Any]:
    return {"ok": False, "code": code, "message": message}


__all__ = ["CsbError", "FakeExecutor", "FakeExecutorServer", "err", "frame"]
