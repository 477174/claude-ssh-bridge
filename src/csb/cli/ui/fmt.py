"""Humanising/escaping helpers. Time is always passed in (never datetime.now())."""
from __future__ import annotations

import shlex
from collections.abc import Sequence
from datetime import datetime


def human_seconds(s: float) -> str:
    s = int(abs(s))
    if s < 60:
        return f"{s}s"
    if s < 3600:
        return f"{s // 60}m"
    if s < 86400:
        h, m = divmod(s // 60, 60)
        return f"{h}h{m:02d}m" if m else f"{h}h"
    d, h = divmod(s // 3600, 24)
    return f"{d}d{h}h" if h else f"{d}d"


def parse_ts(v: object) -> datetime | None:
    if isinstance(v, datetime):
        return v
    if isinstance(v, str):
        try:
            return datetime.fromisoformat(v.replace("Z", "+00:00"))
        except ValueError:
            return None
    return None


def ago(ts: object, now: datetime) -> str:
    t = parse_ts(ts)
    return "never" if t is None else f"{human_seconds((now - t).total_seconds())} ago"


def until(ts: object, now: datetime) -> str:
    t = parse_ts(ts)
    if t is None:
        return "never"
    d = (t - now).total_seconds()
    return "expired" if d <= 0 else f"expires in {human_seconds(d)}"


def truncate(s: str, width: int) -> str:
    return s if len(s) <= width else s[: max(1, width - 1)] + "…"


def short_id(i: str, n: int = 8) -> str:
    return i[:n]


def escape_token(t: str) -> str:
    """Make control chars/newlines/non-ASCII visible (never executes or reflows)."""
    out = []
    for ch in t:
        o = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif o < 32 or o == 127:
            out.append(f"\\x{o:02x}")
        elif o > 126:
            out.append(f"\\u{o:04x}" if o <= 0xFFFF else f"\\U{o:08x}")
        else:
            out.append(ch)
    return "".join(out)


def argv_line(argv: Sequence[str]) -> str:
    return shlex.join([escape_token(a) for a in argv])
