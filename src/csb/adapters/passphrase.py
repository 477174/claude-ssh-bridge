"""H14 passphrase handling: strength policy + TTY-only prompts (never args/env/file/stdin pipes)."""
from __future__ import annotations

import getpass
import math
import os
import unicodedata

from csb.errors import ConfigError, UserAbortError, WeakPassphraseError

BANNED = ("password", "passw0rd", "qwerty", "letmein", "welcome", "admin", "iloveyou", "monkey", "dragon",
          "football", "baseball", "master", "secret", "changeme", "123456", "111111", "000000", "abc123", "asdf", "zxcv")


def normalize(pw: str) -> str:
    return unicodedata.normalize("NFKC", pw)


def estimate_bits(pw: str) -> float:
    """charset-class x effective length; repeats, +/-1 sequences and banned words add no length."""
    p = normalize(pw)
    low = p.lower()
    pool = 0
    pool += 26 if any("a" <= c <= "z" for c in p) else 0
    pool += 26 if any("A" <= c <= "Z" for c in p) else 0
    pool += 10 if any(c.isdigit() for c in p) else 0
    pool += 33 if any(c.isascii() and not c.isalnum() for c in p) else 0
    pool += 100 if any(not c.isascii() for c in p) else 0
    covered = [False] * len(p)
    for w in BANNED:
        i = low.find(w)
        while i != -1:
            covered[i:i + len(w)] = [True] * len(w)
            i = low.find(w, i + 1)
    eff = 0
    prev_d: int | None = None
    for i, c in enumerate(p):
        if covered[i]:
            prev_d = None
            continue
        if i > 0:
            d = ord(c) - ord(p[i - 1])
            if d in (0, 1, -1):
                prev_d = d
                continue
        eff += 1
    return eff * math.log2(pool) if pool else 0.0


def check_strength(pw: str, min_len: int = 12, min_bits: int = 50) -> None:
    p = normalize(pw)
    if len(p) < min_len:
        raise WeakPassphraseError(f"passphrase must be at least {min_len} characters")
    if estimate_bits(p) < min_bits:
        raise WeakPassphraseError(f"passphrase too predictable (< {min_bits} estimated bits); use more varied characters")


def _require_tty() -> None:
    try:
        fd = os.open("/dev/tty", os.O_RDWR)
    except OSError:
        raise ConfigError("passphrase prompt needs an interactive terminal (never read from args/env/stdin)") from None
    os.close(fd)


def _ask(prompt: str) -> str:
    _require_tty()
    try:
        return getpass.getpass(prompt)  # opens /dev/tty itself; echo off
    except (EOFError, KeyboardInterrupt):
        raise UserAbortError("aborted") from None


def prompt_unlock() -> str:
    return _ask("Bridge is LOCKED. Enter unlock passphrase (input hidden): ")


def prompt_new(min_len: int = 12, min_bits: int = 50) -> str:
    a = _ask("New passphrase (input hidden): ")
    check_strength(a, min_len, min_bits)
    if a != _ask("Repeat passphrase: "):
        raise ConfigError("passphrases do not match")
    return a
