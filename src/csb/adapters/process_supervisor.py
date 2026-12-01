"""Process supervisors (ProcessSupervisor port): systemd --user, launchd, foreground (no-op).

Subprocess use is confined to this adapter module; argv lists only, never a shell.
"""
from __future__ import annotations

import asyncio
import os
import re
from collections.abc import Awaitable, Callable
from pathlib import Path

from csb.errors import ConfigError, TunnelError
from csb.ports import ProcessStatus

Runner = Callable[[list[str]], Awaitable[tuple[int, str, str]]]
_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


async def run_argv(argv: list[str], timeout_s: float = 30.0, env: dict[str, str] | None = None) -> tuple[int, str, str]:
    """Run argv (no shell); return (rc, stdout, stderr). rc=127 if the binary is missing."""
    try:
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
        )
    except FileNotFoundError:
        return 127, "", f"{argv[0]}: not found"
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout_s)
    except TimeoutError:
        proc.kill()
        await proc.wait()
        return 124, "", f"{argv[0]}: timeout"
    return proc.returncode or 0, out.decode(errors="replace"), err.decode(errors="replace")


HARDEN_LINES = (
    "InaccessiblePaths=-/mnt -/media -/usr/lib/wsl -/run/WSL -/proc/sys/fs/binfmt_misc",
    "UMask=0077", "SystemCallArchitectures=native",
    "SystemCallFilter=@system-service",
    "SystemCallFilter=~@privileged @resources @mount @swap @reboot @raw-io @cpu-emulation @debug @obsolete",
    "ProtectKernelTunables=yes", "ProtectKernelModules=yes", "ProtectKernelLogs=yes",
    "ProtectControlGroups=yes", "ProtectClock=yes", "ProtectHostname=yes", "PrivateDevices=yes",
    "RestrictNamespaces=yes", "RestrictRealtime=yes", "RestrictSUIDSGID=yes", "LockPersonality=yes",
    "ProtectProc=invisible", "ProcSubset=pid", "MemoryMax=512M", "TasksMax=256",
    "RuntimeDirectory=csb", "RuntimeDirectoryMode=0700",
    # H14: no stale agent socket / tmpfs credential survives a stop or crash
    "ExecStopPost=-/usr/bin/find %t/csb -mindepth 1 -delete",
)
MDWE_LINE = "MemoryDenyWriteExecute=yes"


EXECUTOR_UNITS = ("csb-executor.socket", "csb-executor.service")


async def stop_executor_units(runner: Runner = run_argv) -> None:
    """Panic: `systemctl stop csb-executor.socket csb-executor.service` (system units; needs root, else TunnelError with the hint)."""
    rc, _o, err = await runner(["systemctl", "stop", *EXECUTOR_UNITS])
    if rc != 0:
        raise TunnelError(f"systemctl stop {' '.join(EXECUTOR_UNITS)} failed (rc={rc}): {err.strip()[:200]}", rc=rc)


def _resolv_under_mnt(resolv: str = "/etc/resolv.conf") -> str | None:
    t = os.path.realpath(resolv)
    return t if t.startswith("/mnt/") else None


def harden_systemd_unit(text: str, *, mdwe: bool = True, resolv_target: str | None = None) -> str:
    """Idempotently add the H3 sandbox directives right after `[Service]` (existing keys are never duplicated).
    WSL: /etc/resolv.conf -> /mnt/wsl/resolv.conf would be unreachable behind InaccessiblePaths=/mnt (every DNS lookup fails:
    egress "unknown", tunnel/ssh broken); then /mnt becomes an empty read-only tmpfs holding only that one file."""
    lines: tuple[str, ...] = HARDEN_LINES
    if resolv_target:
        lines = (*(ln.replace("-/mnt ", "") for ln in HARDEN_LINES), "TemporaryFileSystem=/mnt:ro",
                 f"BindReadOnlyPaths={resolv_target}")
    have = {ln for ln in text.splitlines()}
    add = [ln for ln in (*lines, *((MDWE_LINE,) if mdwe else ())) if ln not in have]
    if not add or "[Service]" not in have:
        return text
    return text.replace("[Service]\n", "[Service]\n" + "\n".join(add) + "\n", 1)


def _check_name(name: str) -> str:
    if not _NAME_RE.fullmatch(name):
        raise ConfigError("invalid service name", name=name)
    return name


def pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


class SystemdUserSupervisor:
    def __init__(self, unit_dir: Path | None = None, runner: Runner = run_argv,
                 systemctl: str = "systemctl", mdwe: bool = True) -> None:
        self._mdwe = mdwe
        self._dir = unit_dir or Path.home() / ".config" / "systemd" / "user"
        self._run = runner
        self._ctl = systemctl

    def _unit(self, name: str) -> str:
        return f"{_check_name(name)}.service"

    async def _systemctl(self, *args: str, check: bool = True) -> str:
        rc, out, err = await self._run([self._ctl, "--user", *args])
        if check and rc != 0:
            raise TunnelError(f"systemctl {args[0]} failed: {err.strip()}", rc=rc)
        return out

    def install(self, name: str, unit_text: str) -> Path:
        path = self._dir / self._unit(name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(harden_systemd_unit(unit_text, mdwe=self._mdwe, resolv_target=_resolv_under_mnt()), encoding="utf-8")
        path.chmod(0o644)
        return path

    def uninstall(self, name: str) -> None:
        # Caller runs stop first (async); here only remove the file.
        (self._dir / self._unit(name)).unlink(missing_ok=True)

    async def reload(self) -> None:
        await self._systemctl("daemon-reload")

    async def start(self, name: str) -> None:
        await self._systemctl("start", self._unit(name))

    async def stop(self, name: str) -> None:
        await self._systemctl("stop", self._unit(name))

    async def status(self, name: str) -> ProcessStatus:
        out = await self._systemctl(
            "show", self._unit(name), "--property=ActiveState,MainPID", check=False)
        props = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
        running = props.get("ActiveState") == "active"
        pid = int(props.get("MainPID", "0") or 0) or None
        return ProcessStatus(name=name, running=running, pid=pid if running else None)


class LaunchdSupervisor:
    """Name is used as the launchd Label; unit_text must declare the same Label."""

    def __init__(self, agents_dir: Path | None = None, runner: Runner = run_argv,
                 uid: int | None = None, launchctl: str = "launchctl") -> None:
        self._dir = agents_dir or Path.home() / "Library" / "LaunchAgents"
        self._run = runner
        self._uid = os.getuid() if uid is None else uid
        self._ctl = launchctl

    def _path(self, name: str) -> Path:
        return self._dir / f"{_check_name(name)}.plist"

    def _target(self, name: str) -> str:
        return f"gui/{self._uid}/{_check_name(name)}"

    def install(self, name: str, unit_text: str) -> Path:
        path = self._path(name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(unit_text, encoding="utf-8")
        path.chmod(0o644)
        return path

    def uninstall(self, name: str) -> None:
        self._path(name).unlink(missing_ok=True)

    async def start(self, name: str) -> None:
        rc, _, err = await self._run(
            [self._ctl, "bootstrap", f"gui/{self._uid}", str(self._path(name))])
        if rc != 0 and (await self.status(name)).running is False:
            raise TunnelError(f"launchctl bootstrap failed: {err.strip()}", rc=rc)

    async def stop(self, name: str) -> None:
        rc, _, err = await self._run([self._ctl, "bootout", self._target(name)])
        if rc != 0 and (await self.status(name)).running:
            raise TunnelError(f"launchctl bootout failed: {err.strip()}", rc=rc)

    async def status(self, name: str) -> ProcessStatus:
        rc, out, _ = await self._run([self._ctl, "print", self._target(name)])
        if rc != 0:
            return ProcessStatus(name=name, running=False, pid=None)
        m = re.search(r"^\s*pid = (\d+)", out, re.MULTILINE)
        pid = int(m.group(1)) if m else None
        return ProcessStatus(name=name, running=pid is not None, pid=pid)


class ForegroundSupervisor:
    """No-op supervisor (WSL without systemd / unsupported OS): user runs `csb serve`.
    install() records the unit text under state_dir for reference; status reads an optional
    `<name>.pid` file the foreground process may write."""

    def __init__(self, state_dir: Path) -> None:
        self._dir = state_dir

    def install(self, name: str, unit_text: str) -> Path:
        path = self._dir / f"{_check_name(name)}.foreground"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(unit_text, encoding="utf-8")
        return path

    def uninstall(self, name: str) -> None:
        (self._dir / f"{_check_name(name)}.foreground").unlink(missing_ok=True)

    async def start(self, name: str) -> None:
        _check_name(name)

    async def stop(self, name: str) -> None:
        _check_name(name)

    async def status(self, name: str) -> ProcessStatus:
        pidfile = self._dir / f"{_check_name(name)}.pid"
        try:
            pid = int(pidfile.read_text().strip())
        except (OSError, ValueError):
            return ProcessStatus(name=name, running=False, pid=None)
        alive = pid_alive(pid)
        return ProcessStatus(name=name, running=alive, pid=pid if alive else None)
