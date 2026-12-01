"""Doctor probes for the tunnel (H4/H10): cloudflared version floor, stray credential copies, cert.pem, perms.

Read-only. Never reads or reports secret values (only file names/paths and whether a key is present).
Doctor wires `version_problem` (TunnelStatus.cloudflared_version vs tunnel.min_version) and `credential_findings`.
"""
from __future__ import annotations

import json
import os
import re
import stat
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

_CALVER = re.compile(r"(\d{4})\.(\d+)\.(\d+)")


@dataclass(frozen=True, slots=True)
class Finding:
    level: str  # "WARN" | "FAIL" | "SKIP"
    message: str


def parse_version(text: str | None) -> tuple[int, int, int] | None:
    m = _CALVER.search(text or "")
    return (int(m[1]), int(m[2]), int(m[3])) if m else None


def version_problem(installed: str | None, minimum: str) -> str | None:
    """WARN text when cloudflared is older than `minimum` (or unparseable); None when fine."""
    have, need = parse_version(installed), parse_version(minimum)
    if need is None:
        return None
    if have is None:
        return f"cannot determine cloudflared version (need >= {minimum}); run scripts/update-cloudflared.sh"
    if have < need:
        return f"cloudflared {installed} is older than {minimum}; run scripts/update-cloudflared.sh"
    return None


def default_dirs(*, homes_root: Path = Path("/home"), user_home: Path | None = None) -> list[Path]:
    dirs = [Path("/root/.cloudflared"), Path("/etc/cloudflared"), (user_home or Path.home()) / ".cloudflared"]
    try:
        dirs += [h / ".cloudflared" for h in sorted(homes_root.iterdir())]
    except OSError:
        pass
    seen: list[Path] = []
    for d in dirs:
        if d not in seen:
            seen.append(d)
    return seen


def _is_credential(p: Path) -> bool:
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return isinstance(d, dict) and "TunnelSecret" in d


def credential_findings(*, credentials_file: Path | None, dirs: Iterable[Path] | None = None,
                        running_as_root: bool = False) -> list[Finding]:
    """WARN: extra credential copies, cert.pem anywhere readable. FAIL: csb's credential group/world accessible.
    Directories unreadable to the caller are reported as SKIP (full check needs root)."""
    out: list[Finding] = []
    own = credentials_file.resolve() if credentials_file else None
    if credentials_file is not None:
        try:
            mode = stat.S_IMODE(os.stat(credentials_file).st_mode)
            if mode & 0o077:
                out.append(Finding("FAIL", f"{credentials_file} is group/world accessible ({mode:04o}); chmod 600"))
        except OSError:
            pass  # absent while OFF/locked is the normal H14 state
    for d in (list(dirs) if dirs is not None else default_dirs()):
        try:
            entries = sorted(d.iterdir())
        except FileNotFoundError:
            continue
        except OSError:
            out.append(Finding("SKIP", f"{d} not readable{'' if running_as_root else ' (run doctor as root to check)'}"))
            continue
        for e in entries:
            if e.name == "cert.pem":
                out.append(Finding("WARN", f"{e} exists: full-account tunnel control; delete it after setup"))
            elif e.suffix == ".json" and e.is_file() and (own is None or e.resolve() != own) and _is_credential(e):
                out.append(Finding("WARN", f"extra tunnel credential copy {e}; delete it (csb keeps its own)"))
    return out
