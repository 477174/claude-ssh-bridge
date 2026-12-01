"""Run a command on a pty; when a regex of `on_prompt` appears in the (unread) output, send its value + newline (None = just call it)."""
import os
import pty
import re
import select
import time

ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def pty_run(argv: list[str], on_prompt: dict, timeout: float = 900, scrub: tuple[str, ...] = ()) -> tuple[int, str]:
    pid, fd = pty.fork()
    if pid == 0:
        os.environ.update(NO_COLOR="1", TERM="dumb", COLUMNS="140")
        os.execvp(argv[0], argv)
    out, pos, end = "", 0, time.time() + timeout
    while time.time() < end:
        r, _, _ = select.select([fd], [], [], 0.3)
        if r:
            try:
                d = os.read(fd, 4096)
            except OSError:
                break
            if not d:
                break
            out += ANSI.sub("", d.decode(errors="replace")).replace("\r", "")
        for rx, fn in on_prompt.items():
            m = re.compile(rx).search(out, pos)
            if m:
                pos = max(pos, m.end())
                v = fn()
                if v is not None:
                    os.write(fd, (v + "\n").encode())
    else:
        os.kill(pid, 9)
    _, st = os.waitpid(pid, 0)
    os.close(fd)
    for s in scrub:
        out = out.replace(s, "***")
    return os.waitstatus_to_exitcode(st), out
