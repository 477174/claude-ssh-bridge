"""T10: output cap + timeout kills the whole process group."""
from __future__ import annotations

import asyncio
import os
import time
from pathlib import Path

import pytest

from csb.adapters.ssh_openssh import OpenSshExecutor
from csb.config.schema import AliasCfg, SshCfg
from csb.errors import SshTimeoutError
from csb.ports import SshRequest
from tests.contract._fake_ssh import make_fake_ssh
from tests.fakes.samples import HOST_FP, HOST_KEY

A = AliasCfg(host="web.example.com", user="deploy", host_key_fingerprint=HOST_FP, host_key=HOST_KEY)

TICKET = "1000000-1000060-" + "a" * 32 + "-" + "b" * 64 + "-" + "c" * 64  # v2 wire shape (never verified here: fake ssh)
SOCK = "/run/csb/agent.sock"


def _ex(tmp_path, mode):
    exe = make_fake_ssh(tmp_path, mode)  # creates the fake AND sets its mode (must precede nothing else)
    return OpenSshExecutor(SshCfg(ssh_bin=str(exe)), {"web-1": A}, tmp_path / "c")


async def test_t10_oversized_output_truncated(tmp_path):
    t0 = time.monotonic()
    r = await _ex(tmp_path, "flood").run(SshRequest("web-1", ("cat", "big"), 120, 2048, agent_sock=SOCK, ticket=TICKET))
    assert r.truncated and len(r.stdout) <= 2048
    assert time.monotonic() - t0 < 100  # killed, not waited out


async def test_t10_timeout_kills_process_group(tmp_path):
    with pytest.raises(SshTimeoutError):
        await _ex(tmp_path, "hang").run(SshRequest("web-1", ("sleep", "300"), 1, 1024, agent_sock=SOCK, ticket=TICKET))
    pid = int((tmp_path / "child.pid").read_text())
    for _ in range(30):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return
        # zombie reaped by init may take a moment
        await asyncio.sleep(0.1)
    # still visible: accept only if zombie
    stat = Path(f"/proc/{pid}/stat")
    state = stat.read_text().split()[2] if stat.exists() else "Z"
    assert state == "Z"
