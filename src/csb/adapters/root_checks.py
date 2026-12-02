"""Root-side doctor checks and `csb service harden` steps (H3, H7, H11). Subprocess only via the injected runner."""
from __future__ import annotations

import os
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path

from csb.adapters import fs_attrs
from csb.adapters.process_supervisor import run_argv  # noqa: F401  (re-exported: composition seam)
from csb.config.loader import SYSTEM_INSTALL_META
from csb.config.schema import SYSTEM_CONFIG_POINTER
from csb.errors import ConfigError

Runner = Callable[[list[str]], Awaitable[tuple[int, str, str]]]
MNT_PATHS = ("/mnt/c",)
SEAL_UNIT = "csb-audit-seal"
_SCORE_RE = re.compile(r"exposure level.*?:\s*([0-9]+(?:\.[0-9]+)?)", re.IGNORECASE)


@dataclass(frozen=True)
class RootCheck:
    name: str
    status: str  # ok | warn | fail | skip
    detail: str


def skipped(name: str) -> RootCheck:
    return RootCheck(name, "skip", "skipped (needs root)")


def setpriv_argv(user: str, *cmd: str) -> list[str]:
    return ["setpriv", f"--reuid={user}", f"--regid={user}", "--init-groups",
            "--inh-caps=-all", "--bounding-set=-all", "--no-new-privs", *cmd]


def unit_hides_mnt(text: str) -> bool:
    return ("InaccessiblePaths=" in text and "/mnt" in text) or "TemporaryFileSystem=/mnt:ro" in text


async def check_mnt_writable(run: Runner, user: str, paths: tuple[str, ...] = MNT_PATHS, *, hidden: bool = False) -> RootCheck:
    """Windows drive mounts writable by the service user. `hidden`: the daemon unit hides /mnt (ok); else WARN."""
    if hidden:
        return RootCheck("mnt_writable", "ok", "hidden from the daemon by the unit sandbox")
    bad = []
    for p in paths:
        rc, _o, _e = await run(setpriv_argv(user, "test", "-w", p))
        if rc == 127:
            return RootCheck("mnt_writable", "skip", "setpriv not available")
        if rc == 0:
            bad.append(p)
    if bad:
        return RootCheck("mnt_writable", "warn", f"service user {user!r} can write {', '.join(bad)} and the unit does not hide /mnt (reinstall: csb service install)")
    return RootCheck("mnt_writable", "ok", "not writable by the service user")


def check_unit_text(text: str) -> RootCheck:
    if unit_hides_mnt(text):
        return RootCheck("unit_inaccessible_paths", "ok", "present")
    return RootCheck("unit_inaccessible_paths", "warn", "unit lacks InaccessiblePaths=/mnt (reinstall: csb service install)")


def parse_exposure(out: str) -> float | None:
    m = _SCORE_RE.search(out)
    return float(m.group(1)) if m else None


async def check_exposure(run: Runner, unit: str, warn_above: float = 5.0) -> RootCheck:
    rc, out, _e = await run(["systemd-analyze", "security", unit, "--no-pager"])
    score = parse_exposure(out) if rc == 0 else None
    if score is None:
        return RootCheck("unit_exposure", "skip", "systemd-analyze security unavailable")
    return RootCheck("unit_exposure", "warn" if score > warn_above else "ok", f"exposure {score}")


# ---- harden (H7/H11) ----
def audit_segments(audit_path: Path) -> list[Path]:
    d = audit_path.parent
    if not d.is_dir():
        return []
    names = [p for p in d.iterdir() if p.name == audit_path.name
             or re.fullmatch(re.escape(audit_path.name) + r"\.\d+", p.name)]
    return sorted(p for p in names if p.is_file() and not p.is_symlink())


def seal_segments(paths: list[Path], *, check_only: bool = False,
                  is_ao: Callable[[Path], bool | None] = fs_attrs.is_append_only,
                  set_ao: Callable[[Path], bool | None] = fs_attrs.set_append_only) -> dict[str, str]:
    """name -> 'sealed' | 'already' | 'unsealed' (check_only) | 'unsupported'. Idempotent."""
    res: dict[str, str] = {}
    for p in paths:
        cur = is_ao(p)
        if cur is None:
            res[p.name] = "unsupported"
        elif cur:
            res[p.name] = "already"
        elif check_only:
            res[p.name] = "unsealed"
        else:
            res[p.name] = "sealed" if set_ao(p) else "unsupported"
    return res


def render_seal_units(audit_dir: Path, exe: str, config_path: Path) -> tuple[str, str]:
    """(.path, .service). The dir is also touched by every audit append => service coalesces via a short sleep, no start limit."""
    for v in (str(audit_dir), exe, str(config_path)):
        if re.search(r"[\s\"'\\\x00-\x1f]", v):
            raise ConfigError("unsafe value in seal unit", value=v)
    path = (f"[Unit]\nDescription=csb audit segment sealing trigger\n\n[Path]\nPathModified={audit_dir}\n"
            f"Unit={SEAL_UNIT}.service\n\n[Install]\nWantedBy=multi-user.target\n")
    svc = (f"[Unit]\nDescription=csb seal new audit segments (chattr +a)\nStartLimitIntervalSec=0\n\n"
           f"[Service]\nType=oneshot\nExecStart={exe} --config {config_path} --yes service harden --seal-only\n"
           f"ExecStartPost=/bin/sleep 2\n")
    return path, svc


def write_pointer(config_path: Path, pointer: Path = Path(SYSTEM_CONFIG_POINTER)) -> bool:
    """Write the root-owned discovery pointer; returns False when already correct."""
    if not config_path.is_absolute():
        raise ConfigError("config path must be absolute", path=str(config_path))
    line = f"{config_path}\n"
    try:
        if not pointer.is_symlink() and pointer.read_text() == line:
            return False
    except OSError:
        pass
    pointer.parent.mkdir(parents=True, exist_ok=True)
    tmp = pointer.with_name(pointer.name + ".tmp")
    tmp.write_text(line)
    os.chmod(tmp, 0o644)
    os.replace(tmp, pointer)
    return True


# ---- D1: the csb the service user can run ----
OPT_DIR = Path("/opt/csb")


def tool_spec(read: Callable[[], str | None] | None = None) -> str | None:
    """`uv tool install` spec of the running package (from its PEP 610 direct_url.json), or None when unknown."""
    import json
    from importlib.metadata import PackageNotFoundError, distribution
    try:
        raw = read() if read else distribution("claude-ssh-bridge").read_text("direct_url.json")
        d = json.loads(raw) if raw else None
    except (PackageNotFoundError, ValueError):
        return None
    if not isinstance(d, dict) or not isinstance(d.get("url"), str):
        return None
    vcs = d.get("vcs_info")
    if isinstance(vcs, dict) and vcs.get("vcs") == "git":
        return f"git+{d['url']}" + (f"@{vcs['commit_id']}" if vcs.get("commit_id") else "")
    return str(d["url"])


async def install_tool(run: Runner, spec: str | None, opt: Path = OPT_DIR) -> str:
    """Install csb under `opt` (root-owned, world-readable) so the service user can run it; returns the exe path.
    Without a known source an existing, valid exe is kept; otherwise a ConfigError tells the owner the one manual command."""
    exe = opt / "bin" / "csb"
    if spec is None:
        if exe.is_file():
            return str(exe)
        raise ConfigError(f"cannot determine the csb source; run: UV_TOOL_DIR={opt}/tools UV_TOOL_BIN_DIR={opt}/bin "
                          f"UV_PYTHON_INSTALL_DIR={opt}/python uv tool install --force <source> && chmod -R a+rX {opt}")
    rc, _o, err = await run(["env", f"UV_TOOL_DIR={opt}/tools", f"UV_TOOL_BIN_DIR={opt}/bin",
                             f"UV_PYTHON_INSTALL_DIR={opt}/python", "uv", "tool", "install", "--force", spec])
    if rc != 0:
        raise ConfigError(f"installing csb under {opt} failed (rc={rc}): {err.strip()[-300:]}")
    await run(["chmod", "-R", "a+rX,go-w", str(opt)])
    return str(exe)


def write_install_meta(exe: str, meta: Path = Path(SYSTEM_INSTALL_META)) -> bool:
    """Root-owned install metadata (root:root 0644) naming the service-user-runnable csb; False when already correct."""
    import json
    if not exe.startswith("/"):
        raise ConfigError("exe must be absolute", path=exe)
    text = json.dumps({"exe": exe}) + "\n"
    try:
        if not meta.is_symlink() and meta.read_text() == text:
            return False
    except OSError:
        pass
    meta.parent.mkdir(parents=True, exist_ok=True)
    tmp = meta.with_name(meta.name + ".tmp")
    tmp.write_text(text)
    os.chmod(tmp, 0o644)
    os.replace(tmp, meta)
    return True


async def harden(audit_path: Path, config_path: Path, exe: str, *, check: bool = False, seal_only: bool = False,
                 run: Runner, confirm: Callable[[str], bool], system_dir: Path = Path("/etc/systemd/system"),
                 pointer: Path = Path(SYSTEM_CONFIG_POINTER), wsl_conf: Path = Path("/etc/wsl.conf"),
                 wsl: bool | None = None, is_ao: Callable[[Path], bool | None] = fs_attrs.is_append_only,
                 set_ao: Callable[[Path], bool | None] = fs_attrs.set_append_only) -> dict[str, object]:
    """`csb service harden` (root). `check` = read-only report. Idempotent; every mutation beyond sealing needs confirm()."""
    from csb.adapters import wsl as wslmod
    segs = audit_segments(audit_path)
    report: dict[str, object] = {"segments": seal_segments(segs, check_only=check, is_ao=is_ao, set_ao=set_ao)}
    if seal_only:
        return report
    path_u, svc_u = render_seal_units(audit_path.parent, exe, config_path)
    pu, su = system_dir / f"{SEAL_UNIT}.path", system_dir / f"{SEAL_UNIT}.service"
    units_ok = pu.exists() and su.exists() and pu.read_text() == path_u and su.read_text() == svc_u
    ptr_ok = pointer.exists() and not pointer.is_symlink() and pointer.read_text() == f"{config_path}\n"
    in_wsl = wslmod.is_wsl() if wsl is None else wsl
    snippet = wslmod.render_snippet()
    cur = wsl_conf.read_text() if wsl_conf.exists() else ""
    wsl_todo = in_wsl and wslmod.merge_wsl_conf(cur, snippet) != cur
    report.update(seal_units=units_ok, pointer=ptr_ok, wsl=in_wsl, wsl_snippet=snippet if in_wsl else None, wsl_pending=wsl_todo)
    if check:
        return report
    todo = [x for x, ok in (("audit seal units", units_ok), ("config pointer", ptr_ok)) if not ok] + (["/etc/wsl.conf snippet (needs `wsl --shutdown`)"] if wsl_todo else [])
    if todo and not confirm("csb service harden will write: " + ", ".join(todo)):
        report["declined"] = True
        return report
    if not units_ok:
        system_dir.mkdir(parents=True, exist_ok=True)
        pu.write_text(path_u)
        su.write_text(svc_u)
        for f in (pu, su):
            os.chmod(f, 0o644)
        await run(["systemctl", "daemon-reload"])
        await run(["systemctl", "enable", "--now", f"{SEAL_UNIT}.path"])
    if not ptr_ok:
        write_pointer(config_path, pointer)
    if wsl_todo:
        wsl_conf.write_text(wslmod.merge_wsl_conf(cur, snippet))
    return report
