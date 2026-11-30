"""FALLBACK ~/.ssh/config reader for `alias add`, used only when the `ssh` binary is missing (HostName/User/Port/ProxyJump only;
Include/Match ignored). Normal path = SshConfigResolver (`ssh -G`). Pure python: the CLI never spawns processes. First value wins."""
from __future__ import annotations

import re
from fnmatch import fnmatchcase
from pathlib import Path

_LINE = re.compile(r"^(\w+)\s*=?\s*(.*)$")
WANTED = {"hostname", "user", "port", "proxyjump"}


def _matches(patterns: list[str], alias: str) -> bool:
    hit = False
    for p in patterns:
        if p.startswith("!"):
            if fnmatchcase(alias, p[1:]):
                return False
        elif fnmatchcase(alias, p):
            hit = True
    return hit


def effective(alias: str, path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return {"hostname": alias}
    active = True  # options before the first Host line apply to all hosts
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        m = _LINE.match(line)
        if m is None:
            continue
        key, val = m[1].lower(), m[2].strip().strip('"')
        if key == "host":
            active = _matches(val.split(), alias)
        elif key == "match":
            active = False
        elif active and key in WANTED and key not in out:
            out[key] = val
    out["hostname"] = out.get("hostname", alias).replace("%h", alias)
    return out
