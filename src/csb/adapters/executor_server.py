"""csb-executor: the only privileged component. AF_UNIX server (peer-cred gated), runs `ssh <alias> -- <quoted argv>` as the owner.
Imports only domain + config + ports (+ lazily ssh_runner in main). Behaviour: docs/CONTRACT-AMENDMENT-13.md §2-3."""
from __future__ import annotations

import asyncio
import contextlib
import fcntl
import json
import os
import pwd
import socket
import stat
import struct
import sys
import tomllib
from collections.abc import Awaitable, Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from csb.config.schema import (
    EXECUTOR_AUDIT_PATH,
    EXECUTOR_MAX_REQUEST_BYTES,
    EXECUTOR_STATE_PATH,
    STATE_FILE_MODE,
    SYSTEM_CONFIG_POINTER,
    Config,
)
from csb.domain import exec_wire as w
from csb.domain.audit_chain import GENESIS, compute_hash
from csb.domain.boot import current_boot_id, same_boot
from csb.errors import CsbError

Runner = Callable[..., Awaitable[w.RunOutcome]]
_CRED = struct.Struct("3i")
_AUDIT_TAIL = 65536


def peer_uid(sock: socket.socket) -> int:
    """Kernel-attested uid of the connected peer (SO_PEERCRED on Linux, LOCAL_PEERCRED on macOS). The single peer-cred seam."""
    if sys.platform == "darwin":  # struct xucred { u_int version; uid_t uid; ... }, LOCAL_PEERCRED=1
        raw = sock.getsockopt(0, 1, 76)
        return int(struct.unpack_from("=II", raw)[1])
    _pid, uid, _gid = _CRED.unpack(sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _CRED.size))
    return int(uid)


def _now() -> datetime:
    return datetime.now(UTC)


class ChainedAudit:
    """Append-only hash-chained JSONL (domain.audit_chain). Resumes from the last line. Never receives command output."""

    def __init__(self, path: Path, now: Callable[[], datetime] = _now) -> None:
        self._path, self._now = path, now

    def append(self, event_type: str, payload: Mapping[str, Any]) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self._path, os.O_RDWR | os.O_CREAT | os.O_APPEND, STATE_FILE_MODE)
        with os.fdopen(fd, "r+b") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            seq, prev = self._last(f)
            ts = self._now().isoformat()
            h = compute_hash(prev, seq, ts, event_type, payload)
            line = json.dumps({"seq": seq, "ts": ts, "type": event_type, "payload": payload, "prev_hash": prev, "hash": h},
                              sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            f.write(line.encode("utf-8") + b"\n")
            f.flush()
            os.fsync(f.fileno())

    @staticmethod
    def _last(f: Any) -> tuple[int, str]:
        size = f.seek(0, os.SEEK_END)
        f.seek(max(0, size - _AUDIT_TAIL))
        lines = [x for x in f.read().splitlines() if x.strip()]
        if not lines:
            return 1, GENESIS
        last = json.loads(lines[-1])
        return int(last["seq"]) + 1, str(last["hash"])


class Executor:
    def __init__(self, *, pointer: Path = Path(SYSTEM_CONFIG_POINTER), state_path: Path = Path(EXECUTOR_STATE_PATH),
                 audit_path: Path = Path(EXECUTOR_AUDIT_PATH), runner: Runner, trusted_uid: int = 0,
                 peer_uid_fn: Callable[[socket.socket], int] = peer_uid, uid_of: Callable[[str], int | None] | None = None,
                 environ: Mapping[str, str] | None = None, now: Callable[[], datetime] = _now,
                 boot_id: Callable[[], str | None] = current_boot_id) -> None:
        self._boot_id = boot_id
        self._pointer, self._state, self._runner, self._trusted = pointer, state_path, runner, trusted_uid
        self._audit = ChainedAudit(audit_path, now)
        self._peer_uid, self._uid_of, self._environ, self._now = peer_uid_fn, uid_of or _pwd_uid, environ or os.environ, now
        self._cfg: tuple[tuple[Any, ...], Config] | None = None
        self.inflight = 0
        self.active = 0  # open connections (idle-exit)

    # ---- config (root-owned, fail closed) ----
    def _load_config(self) -> Config:
        try:
            ptr_st = os.stat(self._pointer)
            if not w.config_perms_ok(file_uid=ptr_st.st_uid, file_mode=ptr_st.st_mode, dir_uid=self._dir_st(self._pointer).st_uid,
                                     dir_mode=self._dir_st(self._pointer).st_mode, trusted_uid=self._trusted):
                raise ValueError("pointer_perms")
            self._check_chain(self._pointer)
            path = Path(self._pointer.read_text().strip())
            if not path.is_absolute():
                raise ValueError("pointer_relative")
            st, dst = os.stat(path), self._dir_st(path)
            if not w.config_perms_ok(file_uid=st.st_uid, file_mode=st.st_mode, dir_uid=dst.st_uid, dir_mode=dst.st_mode,
                                     trusted_uid=self._trusted):
                raise ValueError("config_perms")
            self._check_chain(path)
            key = (ptr_st.st_mtime_ns, st.st_mtime_ns, st.st_ino, st.st_size, str(path))
            if self._cfg and self._cfg[0] == key:
                return self._cfg[1]
            cfg = Config.model_validate(tomllib.loads(path.read_text()))
        except Exception as e:
            self._cfg = None
            raise w.WireError("executor_unavailable", "config_invalid") from e
        self._cfg = (key, cfg)
        return cfg

    def _check_chain(self, p: Path) -> None:
        """Every component from `/` to `p` (and to its symlink-resolved target) is trusted-owned and not group/other-writable."""
        for q in dict.fromkeys((p, Path(os.path.realpath(p)))):
            parts = [Path("/"), *[Path("/", *q.parts[1:i + 1]) for i in range(1, len(q.parts))]]
            ents = [(s.st_uid, s.st_mode, stat.S_ISLNK(s.st_mode)) for s in (os.lstat(c) for c in parts)]
            if not w.chain_perms_ok(ents, trusted_uid=self._trusted):
                raise ValueError("config_chain_perms")

    @staticmethod
    def _dir_st(p: Path) -> os.stat_result:
        return os.stat(p.parent)

    def check_config(self) -> Config:
        """Startup gate: raises WireError when the config is unusable."""
        return self._load_config()

    # ---- state ----
    def read_state(self) -> tuple[bool, str | None]:
        try:
            fd = os.open(self._state, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(fd) as f:
                st = os.fstat(f.fileno())
                if not w.state_perms_ok(uid=st.st_uid, mode=st.st_mode, euid=os.geteuid()):
                    return False, None
                d = json.load(f)
            if not isinstance(d, dict) or not isinstance(d.get("on"), bool):
                return False, None
            since = d.get("since") if isinstance(d.get("since"), str) else None
            if d["on"] and not same_boot(d.get("boot_id"), self._boot_id()):
                return False, since  # ON never survives a reboot
            return d["on"], since
        except (OSError, ValueError):
            return False, None

    def write_state(self, on: bool) -> None:
        self._state.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._state.with_name(self._state.name + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, STATE_FILE_MODE)
        with os.fdopen(fd, "w") as f:
            json.dump({"on": on, "since": self._now().isoformat(), "boot_id": self._boot_id()}, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self._state)

    def reset_on_new_boot(self) -> bool:
        """Startup: ON recorded in another boot (or without a boot id) is persisted as OFF. True when it was reset."""
        try:
            d = json.loads(self._state.read_text())
        except (OSError, ValueError):
            return False
        if not isinstance(d, dict) or d.get("on") is not True or same_boot(d.get("boot_id"), self._boot_id()):
            return False
        self.write_state(False)
        self._try_audit("boot_reset", reason="reboot")
        return True

    # ---- connection ----
    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.active += 1
        try:
            await self._serve(reader, writer)
        except Exception:  # noqa: BLE001 - never crash the server; never echo internals
            with contextlib.suppress(Exception):
                await self._reply(writer, w.err_reply("executor_unavailable", "internal"))
        finally:
            self.active -= 1
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        uid = self._peer_uid(writer.get_extra_info("socket"))  # BEFORE reading anything
        try:
            cfg = self._load_config()
        except w.WireError as e:
            self._try_audit("denied", peer_uid=uid, code=e.message)
            return
        owner = self._uid_of(cfg.executor.owner) if cfg.executor.owner else os.geteuid()
        service = self._uid_of(cfg.server.service_user)
        if not w.permitted("status", False, uid, service, owner):
            self._try_audit("denied", peer_uid=uid, code="access_denied")
            return
        try:
            req = await asyncio.wait_for(self._read_request(reader), w.FRAME_TIMEOUT_S)
        except w.WireError as e:
            self._try_audit("rejected", peer_uid=uid, code=e.code, message=e.message)
            if e.message not in ("frame_size", "short_header"):
                await self._reply(writer, w.err_reply(e.code, e.message))
            return
        except (TimeoutError, asyncio.IncompleteReadError, ConnectionError):
            self._try_audit("rejected", peer_uid=uid, code="executor_unavailable", message="read_timeout")
            return
        if not w.permitted(req.op, req.on, uid, service, owner):
            self._try_audit(req.op, peer_uid=uid, alias=req.alias, code="access_denied")
            await self._reply(writer, w.err_reply("access_denied", "access_denied"))
            return
        try:
            fields = await self._dispatch(cfg, req, uid, privileged=uid == 0 or uid == owner)
            await self._reply(writer, w.ok_reply(**fields))
        except w.WireError as e:
            await self._reply(writer, w.err_reply(e.code, e.message))

    async def _read_request(self, reader: asyncio.StreamReader) -> w.Request:
        n = w.frame_length(await reader.readexactly(w.HEADER.size), EXECUTOR_MAX_REQUEST_BYTES)
        return w.parse_request(w.decode_body(await reader.readexactly(n)))

    @staticmethod
    async def _reply(writer: asyncio.StreamWriter, obj: Mapping[str, Any]) -> None:
        writer.write(w.encode_frame(obj))
        await writer.drain()

    # ---- operations ----
    async def _dispatch(self, cfg: Config, req: w.Request, uid: int, *, privileged: bool = False) -> dict[str, Any]:
        if req.op == "status":
            on, since = self.read_state()
            return {"on": on, "since": since, "aliases": sorted(cfg.aliases), "inflight": self.inflight}
        if req.op == "set_on":
            try:
                self.write_state(req.on)
            except OSError as e:
                self._try_audit("set_on", peer_uid=uid, code="executor_unavailable", on=req.on)
                raise w.WireError("executor_unavailable", "state_unwritable") from e
            self._audit_must("set_on", peer_uid=uid, on=req.on, reason=req.reason)
            return {"on": req.on}
        return await self._run(cfg, req, uid, probe_when_off=privileged and req.op == "probe")

    async def _run(self, cfg: Config, req: w.Request, uid: int, *, probe_when_off: bool = False) -> dict[str, Any]:
        argv = req.argv if req.op == "exec" else ("true",)
        base = {"peer_uid": uid, "alias": req.alias, "argv": [w.clip(a, cfg.audit.max_arg_chars) for a in argv]}
        try:
            if not probe_when_off and not self.read_state()[0]:  # owner/root probe works while OFF and never changes state
                raise w.WireError("bridge_disabled", "bridge_disabled")
            if req.alias not in cfg.aliases:
                raise w.WireError("alias_not_allowed", "alias_not_allowed")
            if self.inflight >= cfg.executor.max_concurrent:
                raise w.WireError("executor_unavailable", "overloaded")
        except w.WireError as e:
            self._try_audit(req.op, **base, code=e.code)
            raise
        ex = cfg.executor
        timeout = w.clamp(req.timeout_s or cfg.ssh.exec_timeout_s, ex.max_timeout_s)
        cap = w.clamp(req.max_output_bytes or cfg.ssh.max_output_bytes, ex.max_output_bytes)
        cmd = w.ssh_argv(cfg.ssh.ssh_bin, cfg.ssh.connect_timeout_s, req.alias, argv)
        env = w.child_env(self._environ, ex.ssh_auth_sock)
        try:
            self._audit_must(f"{req.op}_start", **base)  # fail closed: no audit => no spawn
        except OSError as e:
            raise w.WireError("executor_unavailable", "audit_unavailable") from e
        self.inflight += 1
        try:
            out = await self._runner(cmd, env=env, timeout_s=timeout, max_output_bytes=cap)
            bad = w.classify_failure(req.alias, out)
            if bad:
                raise bad
        except CsbError as e:
            code = e.code
            self._try_audit(req.op, **base, code=code)
            raise w.WireError(code, code) from e
        except w.WireError as e:
            self._try_audit(req.op, **base, code=e.code, duration_ms=0)
            raise
        finally:
            self.inflight -= 1
        self._try_audit(req.op, **base, exit_status=out.exit_status, duration_ms=out.duration_ms,
                        bytes=len(out.stdout) + len(out.stderr), truncated=out.truncated)
        return w.result_fields(out)

    # ---- audit ----
    def _audit_must(self, op: str, **payload: Any) -> None:
        self._audit.append(f"executor.{op}", {"op": op, **payload})

    def _try_audit(self, op: str, **payload: Any) -> None:
        try:
            self._audit_must(op, **payload)
        except OSError as e:
            print(f"executor audit write failed: {type(e).__name__}", file=sys.stderr)


def _pwd_uid(name: str) -> int | None:
    try:
        return pwd.getpwnam(name).pw_uid
    except KeyError:
        return None


async def serve(ex: Executor, *, listen_sock: socket.socket | None, path: str, idle_exit_s: int) -> None:
    if listen_sock is not None:
        server = await asyncio.start_unix_server(ex.handle, sock=listen_sock)
    else:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(path)
        server = await asyncio.start_unix_server(ex.handle, path=path)
        os.chmod(path, 0o660)
    loop = asyncio.get_running_loop()
    async with server:
        idle_since = loop.time()
        while True:
            await asyncio.sleep(1)
            if ex.inflight or ex.active:
                idle_since = loop.time()
            elif loop.time() - idle_since >= idle_exit_s:
                return


def main() -> int:
    from csb.adapters.ssh_runner import run_ssh  # lazy: the only adapter dependency

    ex = Executor(runner=run_ssh)
    try:
        cfg = ex.check_config()
    except w.WireError:
        print("executor: refusing to start: config missing/invalid/insecure permissions", file=sys.stderr)
        return 2
    ex.reset_on_new_boot()
    lsock = None
    if os.environ.get("LISTEN_PID") == str(os.getpid()) and os.environ.get("LISTEN_FDS") == "1":
        lsock = socket.socket(fileno=3)
    asyncio.run(serve(ex, listen_sock=lsock, path=cfg.executor.socket_path, idle_exit_s=cfg.executor.idle_exit_s))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
