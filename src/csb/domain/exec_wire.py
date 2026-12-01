"""Executor wire protocol v1 (Amendment 13 §2-3): framing, validation, ssh command building. Pure: no I/O."""
from __future__ import annotations

import json
import re
import shlex
import stat
import struct
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

PROTOCOL_VERSION = 1
FRAME_TIMEOUT_S = 5
HEADER = struct.Struct(">I")
OPS = ("exec", "probe", "status", "set_on")
ARGV_MAX_ITEMS = 256
ARGV_MAX_ITEM_BYTES = 8192
ARGV_MAX_TOTAL_BYTES = 65536
_ALIAS = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,63}")
_HOSTKEY_MARKERS = ("host key verification failed", "remote host identification has changed")


class WireError(Exception):
    """Request rejected; `code` is an errors.py code, `message` is safe to return to the peer."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True, slots=True)
class Request:
    op: str
    alias: str = ""
    argv: tuple[str, ...] = ()
    timeout_s: int = 0
    max_output_bytes: int = 0
    on: bool = False
    reason: str = ""


@dataclass(frozen=True, slots=True)
class RunOutcome:
    exit_status: int
    stdout: bytes
    stderr: bytes
    truncated: bool
    duration_ms: int


def encode_frame(obj: Mapping[str, Any]) -> bytes:
    body = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return HEADER.pack(len(body)) + body


def frame_length(header: bytes, max_bytes: int) -> int:
    """Length from a 4-byte header; 0 or > max_bytes => WireError (caller closes without replying)."""
    if len(header) != HEADER.size:
        raise WireError("executor_unavailable", "short_header")
    (n,) = HEADER.unpack(header)
    if n == 0 or n > max_bytes:
        raise WireError("executor_unavailable", "frame_size")
    return int(n)


def decode_body(body: bytes) -> dict[str, Any]:
    try:
        obj = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as e:
        raise WireError("executor_unavailable", "malformed_frame") from e
    if not isinstance(obj, dict):
        raise WireError("executor_unavailable", "malformed_frame")
    return obj


def ok_reply(**fields: Any) -> dict[str, Any]:
    return {"ok": True, **fields}


def err_reply(code: str, message: str) -> dict[str, Any]:
    return {"ok": False, "code": code, "message": message}


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def valid_alias(alias: Any) -> bool:
    return isinstance(alias, str) and _ALIAS.fullmatch(alias) is not None


def validate_argv(argv: Any) -> tuple[str, ...]:
    bad = WireError("ssh_error", "invalid_argv")
    if not isinstance(argv, list) or not 1 <= len(argv) <= ARGV_MAX_ITEMS:
        raise bad
    total = 0
    for a in argv:
        if not isinstance(a, str) or not a or "\0" in a:
            raise bad
        try:
            n = len(a.encode("utf-8"))
        except UnicodeEncodeError:
            raise bad from None
        total += n
        if n > ARGV_MAX_ITEM_BYTES or total > ARGV_MAX_TOTAL_BYTES:
            raise bad
    return tuple(argv)


def parse_request(obj: Mapping[str, Any]) -> Request:
    """Structural validation only (version, op, field types). Allowlist/limits clamping happen in the server."""
    if obj.get("v") != PROTOCOL_VERSION or not _is_int(obj.get("v")):
        raise WireError("executor_unavailable", "bad_version")
    op = obj.get("op")
    if op not in OPS:
        raise WireError("executor_unavailable", "bad_op")
    if op == "status":
        return Request(op=op)
    if op == "set_on":
        on, reason = obj.get("on"), obj.get("reason", "")
        if not isinstance(on, bool) or not isinstance(reason, str):
            raise WireError("executor_unavailable", "malformed_request")
        return Request(op=op, on=on, reason=reason[:200])
    alias = obj.get("alias")
    if not isinstance(alias, str) or not valid_alias(alias):
        raise WireError("alias_not_allowed", "alias_not_allowed")
    if op == "probe":
        return Request(op=op, alias=alias)
    argv = validate_argv(obj.get("argv"))
    t, m = obj.get("timeout_s"), obj.get("max_output_bytes")
    if not (isinstance(t, int) and isinstance(m, int) and _is_int(t) and _is_int(m) and t >= 1 and m >= 1):
        raise WireError("ssh_error", "invalid_limits")
    return Request(op=op, alias=alias, argv=argv, timeout_s=t, max_output_bytes=m)


def clamp(requested: int, maximum: int) -> int:
    """Limits are only ever lowered."""
    return min(requested, maximum)


def permitted(op: str, on: bool, peer_uid: int, service_uid: int | None, owner_uid: int | None) -> bool:
    """Peer-credential matrix. uid 0 and owner: everything. service uid: all but set_on(True). others: nothing."""
    if peer_uid == 0 or (owner_uid is not None and peer_uid == owner_uid):
        return True
    if service_uid is not None and peer_uid == service_uid:
        return not (op == "set_on" and on)
    return False


def config_perms_ok(*, file_uid: int, file_mode: int, dir_uid: int, dir_mode: int, trusted_uid: int = 0) -> bool:
    """Config must be owned by the trusted uid (root), its dir too, neither group/other-writable."""
    wr = 0o022
    return file_uid == trusted_uid and dir_uid == trusted_uid and not file_mode & wr and not dir_mode & wr


def chain_perms_ok(entries: Sequence[tuple[int, int, bool]], *, trusted_uid: int = 0) -> bool:
    """entries = (uid, mode, is_symlink) for every component from `/` to the file (lstat). Owner must be root or the trusted uid;
    no group/other write, except a sticky directory (only the entry's owner may replace it); a symlink must be trusted-owned."""
    for uid, mode, link in entries:
        if uid not in (0, trusted_uid):
            return False
        if not link and mode & 0o022 and not (stat.S_ISDIR(mode) and mode & stat.S_ISVTX):
            return False
    return True


def state_perms_ok(*, uid: int, mode: int, euid: int) -> bool:
    return uid == euid and not mode & 0o077


def remote_command(argv: tuple[str, ...]) -> str:
    return " ".join(shlex.quote(a) for a in argv)


def ssh_argv(ssh_bin: str, connect_timeout_s: int, alias: str, argv: tuple[str, ...]) -> list[str]:
    return [
        ssh_bin, "-o", "BatchMode=yes", "-o", f"ConnectTimeout={connect_timeout_s}",
        "-o", "ClearAllForwardings=yes", "-o", "ForwardAgent=no",
        "-o", "ForwardX11=no", "-o", "PermitLocalCommand=no", "-o", "ControlPath=none", "-T",
        "--", alias, remote_command(argv),
    ]


def child_env(environ: Mapping[str, str], auth_sock: str | None) -> dict[str, str]:
    env = {"PATH": environ.get("PATH", "/usr/bin:/bin"), "HOME": environ.get("HOME", "/"), "LANG": "C.UTF-8"}
    if auth_sock:
        env["SSH_AUTH_SOCK"] = auth_sock
    return env


def classify_failure(alias: str, outcome: RunOutcome) -> WireError | None:
    """ssh itself failing (exit 255) => typed error; anything else is the remote command's own result."""
    if outcome.exit_status != 255 or outcome.truncated:
        return None
    low = outcome.stderr.decode("utf-8", "replace").lower()
    if any(m in low for m in _HOSTKEY_MARKERS):
        return WireError("host_key_mismatch", f"host key not trusted; run once as the owner: ssh {alias}")
    return WireError("ssh_error", "ssh_connect_failed")


def clip(s: str, n: int) -> str:
    return s if len(s) <= n else s[:n] + "…"


def result_fields(o: RunOutcome) -> dict[str, Any]:
    return {
        "exit_status": o.exit_status, "stdout": o.stdout.decode("utf-8", "replace"),
        "stderr": o.stderr.decode("utf-8", "replace"), "truncated": o.truncated, "duration_ms": o.duration_ms,
    }
