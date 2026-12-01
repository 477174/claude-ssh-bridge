"""Run a command on a pty and answer its hidden passphrase prompts (H14: `csb on` reads /dev/tty only, never argv/env/stdin).
Test-only helper. The passphrase is never printed: output is scrubbed of every answer before it is returned/printed.
CLI: ptyrun.py [--file F | --wrong] [--timeout S] -- cmd...   (answers read from file F, one per prompt, last repeats)."""
import os
import pathlib
import pty
import re
import select
import sys
import time

PROMPT = re.compile(rb"(?i)(passphrase|password)[^\n]*[:?]\s*$")
OFFER = re.compile(rb"\[Y/n\]:\s*$")  # `csb on` TOTP enrolment offer: harness seeds its own TOTP, decline


def run_pty(argv: list[str], answers: list[str], timeout: float = 120.0) -> tuple[int, str]:
    """Returns (exit_code, scrubbed_output). Each prompt consumes the next answer (the last one repeats). 124 on timeout."""
    pid, fd = pty.fork()
    if pid == 0:
        os.execvp(argv[0], argv)
    buf, out, n, end = b"", b"", 0, time.time() + timeout
    rc = 124
    try:
        while time.time() < end:
            r, _, _ = select.select([fd], [], [], 0.5)
            if r:
                try:
                    d = os.read(fd, 4096)
                except OSError:
                    d = b""
                if not d:
                    break
                buf, out = buf + d, out + d
                if OFFER.search(buf):
                    os.write(fd, b"n\n")
                    buf = b""
                elif answers and PROMPT.search(buf.split(b"\n")[-1] if b"\n" in buf else buf):
                    os.write(fd, (answers[min(n, len(answers) - 1)] + "\n").encode())
                    n, buf = n + 1, b""
        else:
            os.kill(pid, 9)
        _, st = os.waitpid(pid, 0)
        rc = 124 if time.time() >= end else os.waitstatus_to_exitcode(st)
    finally:
        os.close(fd)
    text = out.decode(errors="replace")
    for a in set(answers):
        if a:
            text = text.replace(a, "***")
    return rc, text


if __name__ == "__main__":
    a = sys.argv[1:]
    f = a[a.index("--file") + 1] if "--file" in a else None
    sep = a.index("--")
    ans = [pathlib.Path(f).read_text().strip()] if f else []
    code, txt = run_pty(a[sep + 1:], ans, float(a[a.index("--timeout") + 1]) if "--timeout" in a else 120.0)
    sys.stdout.write(txt)
    sys.exit(code)
