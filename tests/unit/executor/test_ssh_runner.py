import asyncio
import os
import sys
import time

import pytest

from csb.adapters.ssh_runner import run_ssh
from csb.errors import SshError, SshTimeoutError

PY = sys.executable
ENV = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}


def alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


async def test_basic():
    o = await run_ssh([PY, "-c", "import sys;print('o');sys.stderr.write('e');sys.exit(3)"], env=ENV, timeout_s=10, max_output_bytes=1024)
    assert (o.exit_status, o.stdout, o.stderr, o.truncated) == (3, b"o\n", b"e", False)


async def test_stdin_is_devnull_and_env_is_exact():
    o = await run_ssh([PY, "-c", "import sys,os;print(repr(sys.stdin.read()), sorted(os.environ))"], env={"A": "1"}, timeout_s=10, max_output_bytes=1024)
    assert o.stdout.startswith(b"'' ") and b"'A'" in o.stdout and b"HOME" not in o.stdout


async def test_cap_truncates_and_kills_group(tmp_path):
    pidf = tmp_path / "pid"
    code = f"import subprocess,sys,time;p=subprocess.Popen(['sleep','300']);open({str(pidf)!r},'w').write(str(p.pid));sys.stdout.write('x'*100000);sys.stdout.flush();time.sleep(300)"
    t = time.monotonic()
    o = await run_ssh([PY, "-c", code], env=ENV, timeout_s=30, max_output_bytes=1000)
    assert o.truncated and len(o.stdout) == 1000 and time.monotonic() - t < 10
    await asyncio.sleep(0.3)
    assert not alive(int(pidf.read_text()))


async def test_timeout_killpg(tmp_path):
    pidf = tmp_path / "pid"
    code = f"import subprocess,time;p=subprocess.Popen(['sleep','300']);open({str(pidf)!r},'w').write(str(p.pid));time.sleep(300)"
    with pytest.raises(SshTimeoutError):
        await run_ssh([PY, "-c", code], env=ENV, timeout_s=1, max_output_bytes=1024)
    await asyncio.sleep(0.3)
    assert not alive(int(pidf.read_text()))


async def test_spawn_failure_is_ssh_error():
    with pytest.raises(SshError):
        await run_ssh(["/nonexistent/ssh"], env=ENV, timeout_s=5, max_output_bytes=1024)


async def test_argv_not_shell_interpreted(tmp_path):
    o = await run_ssh([PY, "-c", "import sys;print(sys.argv[1])", "$(id); `id`"], env=ENV, timeout_s=10, max_output_bytes=1024)
    assert o.stdout == b"$(id); `id`\n"
