"""ExecutorClient: daemon/CLI-side adapter of the privileged executor (Amendment 13 §2). Implements SshExecutor + ExecutorControl.
One framed JSON request per unix-socket connection (4-byte big-endian length + UTF-8 JSON). Every transport/protocol failure
=> ExecutorUnavailableError (fail closed); no fallback to local ssh. Never logs request/response bodies."""
from __future__ import annotations

import asyncio
import json
import struct
from datetime import datetime
from pathlib import Path
from typing import Any

from csb.config.schema import EXECUTOR_MAX_REQUEST_BYTES
from csb.errors import (
    AccessDeniedError,
    AliasNotAllowedError,
    BridgeDisabledError,
    CsbError,
    ExecutorUnavailableError,
    HostKeyMismatchError,
    SshError,
    SshTimeoutError,
)
from csb.ports import ExecutorStatus, SshRequest, SshResult

WIRE_VERSION = 1
MAX_REPLY_BYTES = 2 * 67108864 + 65536  # two streams at the schema maximum + envelope
CONNECT_TIMEOUT_S = 5.0
REPLY_SLACK_S = 15.0  # executor timeout + kill/reap + framing
CONTROL_TIMEOUT_S = 10.0

ERROR_CLASSES: dict[str, type[CsbError]] = {
    "bridge_disabled": BridgeDisabledError, "alias_not_allowed": AliasNotAllowedError, "ssh_error": SshError,
    "ssh_timeout": SshTimeoutError, "host_key_mismatch": HostKeyMismatchError, "access_denied": AccessDeniedError,
    "executor_unavailable": ExecutorUnavailableError,
}


def encode_frame(obj: dict[str, Any]) -> bytes:
    body = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    if len(body) > EXECUTOR_MAX_REQUEST_BYTES:
        raise SshError("request too large", reason="invalid_argv")
    return struct.pack(">I", len(body)) + body


def raise_for_reply(reply: dict[str, Any]) -> None:
    """ok=false => the mapped CsbError (unknown code => ExecutorUnavailableError)."""
    if reply.get("ok") is True:
        return
    code, msg = str(reply.get("code", "")), str(reply.get("message", ""))
    raise ERROR_CLASSES.get(code, ExecutorUnavailableError)(msg or code)


def parse_result(reply: dict[str, Any]) -> SshResult:
    try:
        return SshResult(int(reply["exit_status"]), str(reply["stdout"]), str(reply["stderr"]),
                         bool(reply["truncated"]), int(reply["duration_ms"]))
    except (KeyError, TypeError, ValueError):
        raise ExecutorUnavailableError("malformed executor reply") from None


class ExecutorClient:
    """`socket_path` = executor.socket_path. Peer credentials are the executor's business (SO_PEERCRED)."""

    def __init__(self, socket_path: str | Path, *, connect_timeout_s: float = CONNECT_TIMEOUT_S) -> None:
        self._path, self._connect_timeout = str(socket_path), connect_timeout_s

    async def _call(self, req: dict[str, Any], timeout_s: float) -> dict[str, Any]:
        frame = encode_frame({"v": WIRE_VERSION, **req})
        try:
            r, w = await asyncio.wait_for(asyncio.open_unix_connection(self._path), self._connect_timeout)
        except (OSError, TimeoutError) as e:
            raise ExecutorUnavailableError(f"executor socket unreachable ({type(e).__name__}); is csb-executor.socket active?") from None
        try:
            w.write(frame)
            await w.drain()
            (n,) = struct.unpack(">I", await asyncio.wait_for(r.readexactly(4), timeout_s))
            if n > MAX_REPLY_BYTES:
                raise ExecutorUnavailableError("executor reply too large")
            reply = json.loads(await asyncio.wait_for(r.readexactly(n), timeout_s))
        except (OSError, TimeoutError, asyncio.IncompleteReadError, ValueError, struct.error) as e:
            raise ExecutorUnavailableError(f"executor protocol error ({type(e).__name__})") from None
        finally:
            w.close()
        if not isinstance(reply, dict):
            raise ExecutorUnavailableError("malformed executor reply")
        raise_for_reply(reply)
        return reply

    # ---- SshExecutor ----
    async def run(self, req: SshRequest) -> SshResult:
        reply = await self._call({"op": "exec", "alias": req.alias, "argv": list(req.argv), "timeout_s": req.timeout_s,
                                  "max_output_bytes": req.max_output_bytes}, req.timeout_s + REPLY_SLACK_S)
        return parse_result(reply)

    async def probe(self, alias: str) -> SshResult:
        return parse_result(await self._call({"op": "probe", "alias": alias}, CONTROL_TIMEOUT_S + REPLY_SLACK_S))

    # ---- ExecutorControl ----
    async def status(self) -> ExecutorStatus:
        d = await self._call({"op": "status"}, CONTROL_TIMEOUT_S)
        try:
            since = d.get("since")
            return ExecutorStatus(bool(d["on"]), datetime.fromisoformat(since) if since else None,
                                  tuple(str(a) for a in d.get("aliases", ())), int(d.get("inflight", 0)))
        except (KeyError, TypeError, ValueError):
            raise ExecutorUnavailableError("malformed executor status") from None

    async def set_on(self, on: bool, *, reason: str) -> None:
        await self._call({"op": "set_on", "on": bool(on), "reason": reason}, CONTROL_TIMEOUT_S)
