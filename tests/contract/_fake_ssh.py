"""Helper: builds a fake `ssh` executable (python script) for adapter tests. Behaviour chosen via <dir>/mode file."""
from __future__ import annotations

import stat
import sys
from pathlib import Path

_SCRIPT = '''#!{py}
import json, os, subprocess, sys, time
d = os.path.dirname(os.path.abspath(__file__))
mode = open(os.path.join(d, "mode")).read().strip()
with open(os.path.join(d, "calls.jsonl"), "a") as f:
    f.write(json.dumps({{"argv": sys.argv[1:], "stdin": (sys.stdin.read() if mode == "stdin" else None)}}) + "\\n")
if mode == "flood":
    sys.stdout.write("x" * 5_000_000); sys.stdout.flush(); time.sleep(30)
elif mode == "hang":
    p = subprocess.Popen(["sleep", "300"])
    open(os.path.join(d, "child.pid"), "w").write(str(p.pid))
    time.sleep(300)
elif mode == "hostkey":
    sys.stderr.write("WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!\\nHost key verification failed.\\n"); sys.exit(255)
elif mode == "fail255":
    sys.stderr.write("ssh: connect to host: Connection refused\\n"); sys.exit(255)
else:
    print("ok"); sys.exit(0)
'''


def make_fake_ssh(directory: Path, mode: str = "echo") -> Path:
    exe = directory / "ssh"
    exe.write_text(_SCRIPT.format(py=sys.executable))
    exe.chmod(exe.stat().st_mode | stat.S_IXUSR)
    set_mode(directory, mode)
    return exe


def set_mode(directory: Path, mode: str) -> None:
    (directory / "mode").write_text(mode)


def calls(directory: Path) -> list[dict]:
    import json

    p = directory / "calls.jsonl"
    return [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []
