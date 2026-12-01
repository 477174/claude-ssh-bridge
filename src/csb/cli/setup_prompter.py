"""Prompters for `csb setup`. Secrets/codes: /dev/tty only (never argv/env/stdin/log). QR: terminal only, never a file."""
from __future__ import annotations

import asyncio
import getpass
import io
import os
import re
import sys
from collections.abc import Awaitable, Callable, Sequence

from rich.text import Text

from csb.cli.ui.console import Ui
from csb.cli.ui.theme import STYLES
from csb.errors import ConfigError
from csb.ports import PendingConsent, SetupOptions

POLL_S = 2.0
CODE_RE = re.compile(r"^\d{6}$")


def qr_text(uri: str) -> str:
    import segno
    buf = io.StringIO()
    segno.make(uri).terminal(out=buf, compact=True)
    return buf.getvalue()


def _tty_secret(prompt: str) -> str:
    """Hidden read from /dev/tty. getpass falls back to stdin with a warning when no tty: forbid that."""
    try:
        os.close(os.open("/dev/tty", os.O_RDWR))  # text-mode r+ raises "not seekable" on a tty (misread as "no TTY")
    except OSError:
        raise ConfigError("no TTY available: run `csb setup` from an interactive terminal") from None
    return getpass.getpass(prompt)


class TtyPrompter:
    def __init__(self, ui: Ui, *, ask: Callable[[str], str] | None = None, secret: Callable[[str], str] = _tty_secret,
                 poll_s: float = POLL_S, opts: SetupOptions | None = None) -> None:
        self.ui, self._ask, self._secret, self._poll = ui, ask or input, secret, poll_s
        # `--yes` on a terminal: passphrase and TOTP code are still asked on the tty; every y/n and text question answers like NonInteractivePrompter
        self._auto = NonInteractivePrompter(opts) if opts is not None and opts.assume_yes else None

    def _say(self, text: str, style: str = "") -> None:
        self.ui.console.print(Text(text, style=STYLES.get(style, "") if self.ui.fancy else ""))

    def _why(self, why: str) -> None:
        self._say(f"  {why}", "dim")

    def secret_twice(self, prompt: str, why: str) -> str:
        self._why(why)
        for _ in range(3):
            a = self._secret(f"{prompt}: ")
            if not a:
                self._say("empty value, try again", "warn")
                continue
            if a == self._secret(f"{prompt} (again): "):
                return a
            self._say("entries differ, try again", "warn")
        raise ConfigError("passphrase not confirmed")

    def secret(self, prompt: str, why: str) -> str:
        self._why(why)
        for _ in range(3):
            a = self._secret(f"{prompt}: ")
            if a:
                return a
            self._say("empty value, try again", "warn")
        raise ConfigError("no passphrase entered")

    def notice(self, title: str, lines: Sequence[str]) -> None:
        self._say(title, "info")
        for ln in lines:
            self._say(f"  {ln}")

    def code(self, prompt: str, why: str) -> str:
        self._why(why)
        for _ in range(3):
            c = self._secret(f"{prompt} (6 digits): ").strip()
            if CODE_RE.match(c):
                return c
            self._say("expected 6 digits", "warn")
        raise ConfigError("no valid 6-digit code entered")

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

    async def wait_consent(self, poll: Callable[[], Awaitable[PendingConsent | None]], timeout_s: int) -> PendingConsent | None:
        loop = asyncio.get_running_loop()
        end = loop.time() + timeout_s
        self._say(f"Waiting for the MCP client to connect (up to {timeout_s}s, Ctrl-C skips) ...", "info")
        try:
            while True:
                p = await poll()
                if p is not None:
                    return p
                if loop.time() >= end:
                    return None
                await asyncio.sleep(self._poll)
        except (KeyboardInterrupt, asyncio.CancelledError):
            self._say("skipped: later run `csb pending` / `csb approve <id>`", "warn")
            return None


class NonInteractivePrompter:
    """Defaults or ConfigError("--<flag> is required"). Never auto-approves consent / host-key pins / WSL automount."""

    def __init__(self, opts: SetupOptions) -> None:
        self.opts = opts

    def secret_twice(self, prompt: str, why: str) -> str:
        raise ConfigError("the unlock passphrase needs an interactive terminal (TTY); it is never read from flags/env/stdin")

    def secret(self, prompt: str, why: str) -> str:
        raise ConfigError("the unlock passphrase needs an interactive terminal (TTY); it is never read from flags/env/stdin")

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

    async def wait_consent(self, poll: Callable[[], Awaitable[PendingConsent | None]], timeout_s: int) -> PendingConsent | None:
        return None  # consent is never auto-approved: `csb pending` / `csb approve <id>`


def _flag(question: str) -> str:
    q = question.lower()
    return "hostname" if "hostname" in q else "tunnel-name" if "tunnel" in q else "aliases" if "alias" in q else "yes"


def is_tty() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty()
