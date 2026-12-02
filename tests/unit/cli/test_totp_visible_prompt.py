"""TOTP code prompt: visible (echoed) read from /dev/tty, spaces stripped, exactly 6 digits, re-prompt up to 3. pty-based."""
from __future__ import annotations

import os
import pty
import select
import subprocess
import sys
import time

import pytest

from csb.cli.setup_prompter import read_totp_code
from csb.errors import ConfigError

CHILD = (
    "import sys\n"
    "from csb.cli.setup_prompter import read_totp_code, tty_line\n"
    "c = read_totp_code(tty_line, lambda m: print(m, flush=True), 'Code')\n"
    "print('RESULT:' + c, flush=True)\n"
)


def _pty_child(lines: list[str]) -> str:
    pid, fd = pty.fork()
    if pid == 0:
        os.execv(sys.executable, [sys.executable, "-c", CHILD])
    out, sent = "", 0
    end = time.time() + 20
    while time.time() < end:
        r, _, _ = select.select([fd], [], [], 0.2)
        if r:
            try:
                d = os.read(fd, 4096)
            except OSError:
                break
            if not d:
                break
            out += d.decode(errors="replace")
        if "(6 digits): " in out.split("\n")[-1] and sent < len(lines):
            os.write(fd, (lines[sent] + "\n").encode())
            sent += 1
            time.sleep(0.1)
    os.waitpid(pid, 0)
    return out.replace("\r", "")


def test_pty_visible_echo_strip_spaces_and_reprompt():
    out = _pty_child(["12ab", "12 345 6"])
    assert "expected exactly 6 digits" in out  # bad format re-prompted
    assert "12 345 6" in out  # typed text is echoed: visible
    assert "RESULT:123456" in out


def test_pty_three_bad_tries_fail():
    out = _pty_child(["1", "2", "3"])
    assert out.count("expected exactly 6 digits") == 3 and "RESULT:" not in out


def test_no_tty_is_config_error_never_stdin():
    code = ("import sys\nfrom csb.cli.setup_prompter import tty_line\n"
            "try:\n    tty_line('x')\nexcept Exception as e:\n    print(type(e).__name__)\n")
    r = subprocess.run([sys.executable, "-c", code], input=b"123456\n", capture_output=True, check=False, start_new_session=True, timeout=20)
    assert r.stdout.decode().strip() == "ConfigError"


def test_read_totp_code_fake_ask_strips_and_validates():
    seq = iter(["  12 34 56 ", "7"])
    msgs: list[str] = []
    assert read_totp_code(lambda p: next(seq), msgs.append, "C") == "123456"
    seq = iter(["x", "y", "z"])
    with pytest.raises(ConfigError):
        read_totp_code(lambda p: next(seq), msgs.append, "C")
