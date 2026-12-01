"""Spawns ssh for the executor: argv only, own process group, capped pipes, killpg on timeout/cap."""
from __future__ import annotations

import asyncio
import contextlib
import os
import signal
import time
from collections.abc import Mapping, Sequence

from csb.domain.exec_wire import RunOutcome
from csb.errors import SshError, SshTimeoutError

_CHUNK = 65536


def _killpg(pid: int) -> None:
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(pid, signal.SIGKILL)


async def run_ssh(argv: Sequence[str], *, env: Mapping[str, str], timeout_s: int, max_output_bytes: int) -> RunOutcome:
    t0 = time.monotonic()
    try:
        proc = await asyncio.create_subprocess_exec(
            *argv, stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE, env=dict(env), start_new_session=True,
        )
    except OSError as e:
        raise SshError("ssh_spawn_failed") from e
    bufs: dict[str, bytearray] = {"out": bytearray(), "err": bytearray()}
    breached = asyncio.Event()

    async def pump(stream: asyncio.StreamReader, key: str) -> None:
        buf = bufs[key]
        while chunk := await stream.read(_CHUNK):
            room = max_output_bytes - len(buf)
            buf += chunk[:room]
            if len(chunk) > room:
                breached.set()
                _killpg(proc.pid)
                return

    async def work() -> None:
        assert proc.stdout and proc.stderr
        await asyncio.gather(pump(proc.stdout, "out"), pump(proc.stderr, "err"))
        await proc.wait()

    task = asyncio.ensure_future(work())
    try:
        await asyncio.wait_for(task, timeout_s)
    except asyncio.TimeoutError:
        _killpg(proc.pid)
        task.cancel()
        await proc.wait()
        raise SshTimeoutError("ssh_timeout") from None
    except BaseException:
        _killpg(proc.pid)
        task.cancel()
        await proc.wait()
        raise
    if breached.is_set():
        await proc.wait()
    return RunOutcome(proc.returncode if proc.returncode is not None else -1, bytes(bufs["out"]), bytes(bufs["err"]),
                      breached.is_set(), int((time.monotonic() - t0) * 1000))
