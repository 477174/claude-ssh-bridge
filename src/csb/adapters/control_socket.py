"""Admin control channel: unix socket (0600), SO_PEERCRED/LOCAL_PEERCRED uid check, line-delimited JSON."""
from __future__ import annotations

import asyncio
import json
import os
import socket
import struct
import sys
from collections.abc import Collection
from pathlib import Path
from typing import Any

from csb.adapters.approval_oob import Ops
from csb.errors import CsbError

MAX_LINE = 65536


def _root_unmapped(uid_map: str | None = None) -> bool:
    """True when this process lives in a user namespace that does not map uid 0 (systemd user-unit sandbox: ProtectHome=tmpfs,
    PrivateTmp ... => map `<own> <own> 1`). Root peers are then reported by SO_PEERCRED as the overflow uid."""
    try:
        text = uid_map if uid_map is not None else Path("/proc/self/uid_map").read_text()
        for ln in text.splitlines():
            inside, _outside, count = (int(x) for x in ln.split()[:3])
            if inside <= 0 < inside + count:
                return False
        return bool(text.strip())
    except (OSError, ValueError):
        return False


def _overflow_uid() -> int:
    try:
        return int(Path("/proc/sys/kernel/overflowuid").read_text())
    except (OSError, ValueError):
        return 65534


def peer_uid(sock: socket.socket) -> int:
    if sys.platform == "darwin":  # struct xucred { u_int version; uid_t uid; ... }, LOCAL_PEERCRED=1
        raw = sock.getsockopt(0, 1, 76)
        return int(struct.unpack_from("=II", raw)[1])
    raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    return int(struct.unpack("3i", raw)[1])


class ControlSocketServer:
    def __init__(self, path: Path, ops: Ops, *, allowed_uids: Collection[int] | None = None) -> None:
        self._path = Path(path)
        self._ops = ops
        self._uids = frozenset(allowed_uids if allowed_uids is not None else {os.getuid()})
        self._root_is_overflow = _root_unmapped()
        self._server: asyncio.AbstractServer | None = None

    async def start(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._path.unlink(missing_ok=True)
        old = os.umask(0o177)
        try:
            self._server = await asyncio.start_unix_server(self._handle, path=str(self._path))
        finally:
            os.umask(old)
        os.chmod(self._path, 0o600)

    async def stop(self) -> None:
        if self._server:
            self._server.close()
            await self._server.wait_closed()
        self._path.unlink(missing_ok=True)

    async def _reply(self, w: asyncio.StreamWriter, obj: dict[str, Any]) -> None:
        w.write(json.dumps(obj, separators=(",", ":")).encode() + b"\n")
        await w.drain()

    async def _handle(self, r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        try:
            try:
                uid = peer_uid(w.get_extra_info("socket"))
            except (OSError, AttributeError):
                return
            if self._root_is_overflow and uid == _overflow_uid():
                uid = 0  # root inside our sandbox namespace: only root (or a csb-owned process) can open the 0600 socket in the 0700 run dir
            if uid not in self._uids:
                await self._reply(w, {"ok": False, "error": {"code": "access_denied", "message": "peer not allowed"}})
                return
            try:
                req = json.loads(await asyncio.wait_for(r.readuntil(b"\n"), timeout=10))
                fn = self._ops[str(req["op"])]
            except (ValueError, KeyError, TypeError, asyncio.LimitOverrunError,
                    asyncio.IncompleteReadError, TimeoutError):
                await self._reply(w, {"ok": False, "error": {"code": "bad_request", "message": "bad request"}})
                return
            try:
                data = await fn(dict(req.get("args") or {}), uid)
                await self._reply(w, {"ok": True, "data": data})
            except CsbError as e:
                await self._reply(w, {"ok": False, "error": {"code": e.code, "message": str(e)}})
            except Exception:  # noqa: BLE001 - never leak internals over the socket
                await self._reply(w, {"ok": False, "error": {"code": "internal", "message": "internal error"}})
        finally:
            w.close()


async def control_request(
    path: Path, op: str, args: dict[str, Any] | None = None, *, timeout_s: float = 10.0
) -> dict[str, Any]:
    """Client used by the CLI. Returns the decoded reply `{ok, data|error}`."""
    r, w = await asyncio.wait_for(asyncio.open_unix_connection(str(path)), timeout_s)
    try:
        w.write(json.dumps({"op": op, "args": args or {}}).encode() + b"\n")
        await w.drain()
        out = json.loads(await asyncio.wait_for(r.readline(), timeout_s))
        return dict(out)
    finally:
        w.close()


def unlock_ops(svc: Any) -> Ops:
    """H14 ops for ControlSocketServer (peer uid already enforced by the server). `svc` = application.unlock.UnlockService.
    The passphrase travels only in this one JSON line; it is never echoed in replies or errors."""
    async def unlock(args: dict[str, Any], uid: int) -> dict[str, Any]:
        pw = args.get("passphrase")
        if not isinstance(pw, str) or not pw:
            raise CsbError("passphrase required")
        sock = await svc.unlock(pw, peer_uid=uid)
        return {"unlocked": True, "agent": sock is not None}

    async def lock(args: dict[str, Any], uid: int) -> dict[str, Any]:
        svc.lock("cli")
        return {"unlocked": False}

    async def vault_status(args: dict[str, Any], uid: int) -> dict[str, Any]:
        return {"unlocked": bool(svc.unlocked), "retry_after_s": svc.retry_after_s()}

    return {"unlock": unlock, "lock": lock, "vault_status": vault_status}


async def unlock_request(path: Path, passphrase: str, *, timeout_s: float = 30.0) -> dict[str, Any]:
    """CLI side of `unlock`: one JSON line, buffer zeroed best-effort after send."""
    buf = bytearray(json.dumps({"op": "unlock", "args": {"passphrase": passphrase}}).encode() + b"\n")
    r, w = await asyncio.wait_for(asyncio.open_unix_connection(str(path)), timeout_s)
    try:
        w.write(bytes(buf))
        await w.drain()
        return dict(json.loads(await asyncio.wait_for(r.readline(), timeout_s)))
    finally:
        for i in range(len(buf)):
            buf[i] = 0
        w.close()
