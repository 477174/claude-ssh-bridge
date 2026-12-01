"""WSL detection + `/etc/wsl.conf` hardening snippet (never applied without confirmation by the caller)."""
from __future__ import annotations

from pathlib import Path


def is_wsl(proc_version: str | None = None, run_wsl_exists: bool | None = None) -> bool:
    if proc_version is None:
        try:
            proc_version = Path("/proc/version").read_text(errors="replace")
        except OSError:
            proc_version = ""
    if run_wsl_exists is None:
        run_wsl_exists = Path("/run/WSL").exists()
    return "microsoft" in proc_version.lower() or run_wsl_exists


def render_snippet(*, disable_automount: bool = False) -> str:
    auto = "enabled=false" if disable_automount else 'options="metadata,umask=077,fmask=177"'
    return f"[automount]\n{auto}\n\n[interop]\nenabled=false\nappendWindowsPath=false\n"


def merge_wsl_conf(existing: str, snippet: str) -> str:
    """Append the snippet unless every line of it is already present (idempotent)."""
    have = {ln.strip() for ln in existing.splitlines()}
    if all(ln.strip() in have for ln in snippet.splitlines() if ln.strip()):
        return existing
    sep = "" if not existing or existing.endswith("\n") else "\n"
    return f"{existing}{sep}\n# csb hardening (csb service harden)\n{snippet}" if existing else snippet
