"""OpenSSH `SshExecutor` adapter. Only place (with target_installer) that spawns ssh."""
from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import os
import re
import shlex
import signal
import time
from collections.abc import Callable, Mapping
from pathlib import Path

from csb.config.schema import GATE_WIRE_VERSION, AliasCfg, SshCfg
from csb.errors import (
    AliasNotAllowedError,
    BridgeLockedError,
    HostKeyMismatchError,
    SshError,
    SshTimeoutError,
)
from csb.ports import SshRequest, SshResult

ALIAS_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
GATE_CMD = "csb-gate"
GATE_VERSION = GATE_WIRE_VERSION
_HOSTKEY_MARKERS = (
    "REMOTE HOST IDENTIFICATION HAS CHANGED",
    "Host key verification failed",
    "No ED25519 host key is known",
    "No RSA host key is known",
    "Offending key",
)
_KILL_GRACE_S = 2.0


_TICKET_RE = re.compile(r"^[0-9a-f-]+$")


def encode_remote_command(argv: tuple[str, ...] | list[str], ticket: str) -> str:
    """Wire v2: `csb-gate v2 <ticket> <hex(arg)>...` (only [0-9a-f -] reaches the remote login shell), shlex-joined."""
    if not argv:
        raise SshError("empty argv")
    if not ticket or not _TICKET_RE.fullmatch(ticket):
        raise SshError("ticket missing or malformed")
    for a in argv:
        if a == "" or "\0" in a:
            raise SshError("argv items must be non-empty and NUL-free")
    return shlex.join([GATE_CMD, GATE_VERSION, ticket, *(a.encode().hex() for a in argv)])


PING_COMMAND = shlex.join([GATE_CMD, GATE_VERSION, "ping"])


def scrubbed_env(agent_sock: str | None = None) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/"),
        "LANG": os.environ.get("LANG", "C"),
    }
    if agent_sock:
        env["SSH_AUTH_SOCK"] = agent_sock
    return env


def kill_group(pid: int) -> None:
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(pid, signal.SIGKILL)


async def run_capped(
    argv: list[str], *, timeout_s: float, max_bytes: int, stdin_data: bytes | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[int, bytes, bytes, bool, int]:
    """Spawn argv (no shell) in its own session; stream-cap combined output; kill the whole group on timeout/cap.
    Returns (rc, stdout, stderr, truncated, duration_ms). Raises SshTimeoutError."""
    start = time.monotonic()
    proc = await asyncio.create_subprocess_exec(
        *argv,
        stdin=asyncio.subprocess.PIPE if stdin_data is not None else asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=dict(env) if env is not None else scrubbed_env(),
        start_new_session=True,
    )
    out = bytearray()
    err = bytearray()
    state: dict[str, int] = {"total": 0, "truncated": 0}

    async def pump(stream: asyncio.StreamReader, buf: bytearray) -> None:
        while chunk := await stream.read(65536):
            room = max_bytes - state["total"]
            if room > 0:
                buf += chunk[:room]
                state["total"] += min(room, len(chunk))
            if len(chunk) > room:
                state["truncated"] = 1
                kill_group(proc.pid)
                return

    async def feed() -> None:
        assert proc.stdin is not None
        try:
            proc.stdin.write(stdin_data or b"")
            await proc.stdin.drain()
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            with contextlib.suppress(Exception):
                proc.stdin.close()

    assert proc.stdout is not None and proc.stderr is not None
    tasks = [asyncio.ensure_future(pump(proc.stdout, out)), asyncio.ensure_future(pump(proc.stderr, err))]
    if stdin_data is not None:
        tasks.append(asyncio.ensure_future(feed()))
    try:
        await asyncio.wait_for(asyncio.gather(*tasks, proc.wait()), timeout=timeout_s)
    except TimeoutError:
        kill_group(proc.pid)
        for t in tasks:
            t.cancel()
        with contextlib.suppress(Exception):
            await asyncio.wait_for(proc.wait(), _KILL_GRACE_S)
        raise SshTimeoutError(f"timeout after {timeout_s}s") from None
    except BaseException:
        kill_group(proc.pid)
        raise
    kill_group(proc.pid)  # reap stragglers in the group
    rc = proc.returncode if proc.returncode is not None else -1
    return rc, bytes(out), bytes(err), bool(state["truncated"]), int((time.monotonic() - start) * 1000)


def fingerprint_sha256(key_b64: str) -> str:
    digest = hashlib.sha256(base64.b64decode(key_b64)).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


class OpenSshExecutor:
    """`ssh_config_path` = csb-generated fragment (Host <alias> blocks), used with -F; user's ~/.ssh/config never read."""

    def __init__(self, ssh: SshCfg, aliases: Mapping[str, AliasCfg], ssh_config_path: Path,
                 agent_sock: Callable[[], str | None] = lambda: None) -> None:
        """`agent_sock`: current private-agent socket (probe has no SshRequest; SshAgent.socket_path)."""
        self._agent_sock = agent_sock
        self._ssh = ssh
        self._aliases = aliases
        self._config = Path(ssh_config_path)

    def _check_alias(self, alias: str) -> AliasCfg:
        if not ALIAS_RE.fullmatch(alias) or alias not in self._aliases:
            raise AliasNotAllowedError(f"alias not allowed: {alias!r}")
        return self._aliases[alias]

    def build_argv(self, alias: str, remote_command: str, agent_sock: str | None = None) -> list[str]:
        self._check_alias(alias)
        known = str(Path(self._ssh.known_hosts_path).expanduser())
        return [
            self._ssh.ssh_bin,
            "-F", str(self._config),
            "-a", "-x", "-T",
            "-o", "BatchMode=yes",
            *(["-o", f"IdentityAgent={agent_sock}", "-o", "IdentitiesOnly=no"] if agent_sock else ["-o", "IdentitiesOnly=yes"]),
            "-o", "StrictHostKeyChecking=yes",
            "-o", f"UserKnownHostsFile={known}",
            "-o", "GlobalKnownHostsFile=/dev/null",
            "-o", "UpdateHostKeys=no",
            "-o", "ClearAllForwardings=yes",
            "-o", f"ConnectTimeout={self._ssh.connect_timeout_s}",
            alias,
            "--",
            remote_command,
        ]

    async def run(self, req: SshRequest) -> SshResult:
        self._check_alias(req.alias)
        if not req.agent_sock:  # H14: no agent => vault locked; never fall back to a key file
            raise BridgeLockedError("bridge is locked: no ssh agent")
        if req.ticket is None:  # H1: the gate refuses ticketless commands; fail before spawning ssh
            raise SshError("ticket required")
        remote = encode_remote_command(req.argv, req.ticket)
        argv = self.build_argv(req.alias, remote, req.agent_sock)
        rc, out, err, trunc, ms = await run_capped(
            argv, timeout_s=req.timeout_s, max_bytes=req.max_output_bytes, env=scrubbed_env(req.agent_sock))
        stderr = err.decode(errors="replace")
        if rc == 255:
            if any(m in stderr for m in _HOSTKEY_MARKERS):
                raise HostKeyMismatchError(f"host key verification failed for {req.alias}")
            if not trunc:
                raise SshError(f"ssh failed for {req.alias}: {stderr.strip()[-500:]}")
        return SshResult(rc, out.decode(errors="replace"), stderr, trunc, ms)

    async def probe(self, alias: str) -> SshResult:
        self._check_alias(alias)
        sock = self._agent_sock()
        if not sock:
            raise BridgeLockedError("bridge is locked: no ssh agent")
        argv = self.build_argv(alias, PING_COMMAND, sock)
        rc, out, err, trunc, ms = await run_capped(
            argv, timeout_s=self._ssh.connect_timeout_s + 10, max_bytes=4096, env=scrubbed_env(sock)
        )
        stderr = err.decode(errors="replace")
        if rc == 255 and any(m in stderr for m in _HOSTKEY_MARKERS):
            raise HostKeyMismatchError(f"host key verification failed for {alias}")
        return SshResult(rc, out.decode(errors="replace"), stderr, trunc, ms)

    async def scan_host_key(self, alias: str) -> tuple[str, str]:
        cfg = self._check_alias(alias)
        argv = ["ssh-keyscan", "-t", "ed25519", "-p", str(cfg.port), "-T", str(self._ssh.connect_timeout_s), "--", cfg.host]
        _rc, out, err, _, _ = await run_capped(argv, timeout_s=self._ssh.connect_timeout_s + 5, max_bytes=65536)
        for line in out.decode(errors="replace").splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[1] == "ssh-ed25519":
                host = cfg.host if cfg.port == 22 else f"[{cfg.host}]:{cfg.port}"
                return f"{host} {parts[1]} {parts[2]}", fingerprint_sha256(parts[2])
        raise SshError(f"no ed25519 host key from {cfg.host}: {err.decode(errors='replace').strip()[-300:]}")
