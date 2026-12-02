"""Prompters for `csb setup`. TOTP codes: /dev/tty only (never argv/env/stdin/log). QR: terminal only, never a file."""
from __future__ import annotations

import asyncio
import io
import os
import re
import sys
from collections.abc import Awaitable, Callable, Sequence

from rich.text import Text

from csb.cli.ui.console import Ui
from csb.cli.ui.theme import STYLES
from csb.errors import ConfigError
from csb.ports import SetupOptions

POLL_S = 2.0
CODE_RE = re.compile(r"^\d{6}$")
CODE_TRIES = 3


def qr_text(uri: str) -> str:
    import segno
    buf = io.StringIO()
    segno.make(uri).terminal(out=buf, compact=True)
    return buf.getvalue()


def tty_line(prompt: str) -> str:
    """Visible line read from /dev/tty (the terminal echoes it). Never stdin, never hidden: no TTY -> ConfigError."""
    try:
        fd = os.open("/dev/tty", os.O_RDWR)
    except OSError:
        raise ConfigError("no TTY available: run from an interactive terminal") from None
    try:
        os.write(fd, prompt.encode())
        buf = bytearray()
        while not buf.endswith(b"\n"):
            ch = os.read(fd, 1)
            if not ch:
                break
            buf += ch
    finally:
        os.close(fd)
    return buf.decode(errors="replace").strip()


def read_totp_code(ask: Callable[[str], str], say: Callable[[str], None], prompt: str) -> str:
    """Visible 6-digit code: spaces removed, exactly 6 digits, re-prompt up to CODE_TRIES. The value is never logged."""
    for _ in range(CODE_TRIES):
        c = ask(f"{prompt} (6 digits): ").replace(" ", "")
        if CODE_RE.match(c):
            return c
        say("not a 6-digit code (expected exactly 6 digits); try again")
    raise ConfigError("no valid 6-digit code entered")


class TtyPrompter:
    def __init__(self, ui: Ui, *, ask: Callable[[str], str] | None = None, line: Callable[[str], str] = tty_line,
                 poll_s: float = POLL_S, opts: SetupOptions | None = None) -> None:
        self.ui, self._ask, self._line, self._poll = ui, ask or input, line, poll_s
        # `--yes` on a terminal: the TOTP code is still asked on the tty; every y/n and text question answers like NonInteractivePrompter
        self._auto = NonInteractivePrompter(opts) if opts is not None and opts.assume_yes else None

    def _say(self, text: str, style: str = "") -> None:
        self.ui.console.print(Text(text, style=STYLES.get(style, "") if self.ui.fancy else ""))

    def _why(self, why: str) -> None:
        self._say(f"  {why}", "dim")

    def notice(self, title: str, lines: Sequence[str]) -> None:
        self._say(title, "info")
        for ln in lines:
            self._say(f"  {ln}")

    def code(self, prompt: str, why: str) -> str:
        self._why(why)
        return read_totp_code(self._line, lambda m: self._say(m, "warn"), prompt)

    def text(self, question: str, why: str, default: str | None) -> str:
        if self._auto is not None:
            return self._auto.text(question, why, default)
        self._why(why)
        r = self._ask(f"{question}" + (f" [{default}]" if default else "") + ": ").strip()
        if r:
            return r
        if default is not None:
            return default
        raise ConfigError(f"{question}: a value is required")

    def confirm(self, question: str, why: str, default: bool) -> bool:
        if self._auto is not None:
            return self._auto.confirm(question, why, default)
        self._why(why)
        r = self._ask(f"{question} [{'Y/n' if default else 'y/N'}] ").strip().lower()
        return default if not r else r in ("y", "yes")

    def checklist(self, question: str, why: str, items: Sequence[tuple[str, str]], preselected: Sequence[str]) -> list[str]:
        self._why(why)
        self._say(question)
        pre = set(preselected)
        for i, (k, label) in enumerate(items, 1):
            self._say(f"  {i}. [{'x' if k in pre else ' '}] {k}  {label}")
        default = ",".join(str(i) for i, (k, _) in enumerate(items, 1) if k in pre)
        raw = self._ask(f"numbers or names, comma-separated, 'none' for nothing [{default}]: ").strip()
        if not raw:
            return [k for k, _ in items if k in pre]
        if raw.lower() == "none":
            return []
        keys = [k for k, _ in items]
        out: list[str] = []
        for tok in (t.strip() for t in raw.split(",") if t.strip()):
            k = keys[int(tok) - 1] if tok.isdigit() and 0 < int(tok) <= len(keys) else tok
            if k not in keys:
                raise ConfigError(f"unknown choice: {tok}")
            if k not in out:
                out.append(k)
        return out

    def show_qr(self, uri: str) -> None:
        self.ui.console.print(Text(qr_text(uri)), soft_wrap=False)  # terminal only; nothing is written to disk
        self._say("Scan with your authenticator app (shown once).")

    async def wait_first_grant(self, poll: Callable[[], Awaitable[bool]], timeout_s: int) -> bool:
        loop = asyncio.get_running_loop()
        end = loop.time() + timeout_s
        self._say(f"Waiting for Claude to connect (up to {timeout_s}s, Ctrl-C skips) ...", "info")
        try:
            while True:
                if await poll():
                    self._say("Connected: a client is authorized.", "ok")
                    return True
                if loop.time() >= end:
                    self._say("No client connected yet: use the steps above any time.", "warn")
                    return False
                await asyncio.sleep(self._poll)
        except (KeyboardInterrupt, asyncio.CancelledError):
            self._say("skipped: connect later with the steps above", "warn")
            return False


class NonInteractivePrompter:
    """Defaults or ConfigError("--<flag> is required"). Never approves a default-No question."""

    def __init__(self, opts: SetupOptions) -> None:
        self.opts = opts

    def notice(self, title: str, lines: Sequence[str]) -> None:
        print("\n".join([title, *(f"  {ln}" for ln in lines)]), file=sys.stderr)  # informational only: never prompts, never fails

    def code(self, prompt: str, why: str) -> str:
        raise ConfigError("the TOTP code needs an interactive terminal (TTY); run `csb auth totp enroll` there")

    def text(self, question: str, why: str, default: str | None) -> str:
        if default is None:
            raise ConfigError(f"--{_flag(question)} is required (non-interactive): {question}")
        return default

    def confirm(self, question: str, why: str, default: bool) -> bool:
        # --yes accepts install plans only; every default-No safety question stays No.
        if default and not self.opts.assume_yes:
            raise ConfigError(f"--yes is required (non-interactive): {question}")
        return default

    def checklist(self, question: str, why: str, items: Sequence[tuple[str, str]], preselected: Sequence[str]) -> list[str]:
        if self.opts.aliases is not None:
            return list(self.opts.aliases)
        if preselected:
            return list(preselected)
        raise ConfigError("--aliases is required (non-interactive)")

    def show_qr(self, uri: str) -> None:
        raise ConfigError("the TOTP QR needs an interactive terminal (TTY)")

    async def wait_first_grant(self, poll: Callable[[], Awaitable[bool]], timeout_s: int) -> bool:
        return await poll()  # non-interactive: report the current state, never block waiting for a human


def _flag(question: str) -> str:
    q = question.lower()
    return "hostname" if "hostname" in q else "tunnel-name" if "tunnel" in q else "aliases" if "alias" in q else "yes"


def is_tty() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty()
