"""cloudflared TunnelController: csb runs its OWN cloudflared process using a LOCAL ingress file
(hostname -> http://127.0.0.1:<port>, catch-all 404) so that stopping it cuts the hostname.

The ingress text comes from the SSOT generator (injected `render`: enabled -> text); this adapter
never builds config itself. Credentials are only referenced by path (--cred-file) and never logged.
"""
from __future__ import annotations

import asyncio
import os
import re
import signal
from collections.abc import Callable
from pathlib import Path

from csb.adapters.process_supervisor import Runner, pid_alive, run_argv
from csb.errors import TunnelError
from csb.ports import TunnelStatus

_VERSION_RE = re.compile(r"(\d{4}\.\d+\.\d+)")


class CloudflaredController:
    provider = "cloudflare"

    def __init__(
        self,
        *,
        bin: str,
        tunnel_name: str,
        credentials_file: Path | None,
        state_dir: Path,
        render: Callable[[bool], str],
        runner: Runner = run_argv,
        stop_grace_s: float = 5.0,
    ) -> None:
        self._bin = bin
        self._name = tunnel_name
        self._cred = credentials_file
        self._dir = state_dir
        self._render = render
        self._run = runner
        self._grace = stop_grace_s
        self.ingress_path = state_dir / "cloudflared.yml"
        self._pidfile = state_dir / "cloudflared.pid"
        self._log = state_dir / "cloudflared.log"

    # -- helpers
    def _write_ingress(self, enabled: bool) -> None:
        self._dir.mkdir(parents=True, exist_ok=True)
        tmp = self.ingress_path.with_suffix(".yml.tmp")
        tmp.write_text(self._render(enabled), encoding="utf-8")
        tmp.chmod(0o640)
        os.replace(tmp, self.ingress_path)

    def _pid(self) -> int | None:
        try:
            pid = int(self._pidfile.read_text().strip())
        except (OSError, ValueError):
            return None
        return pid if pid_alive(pid) else None

    async def _version(self) -> str | None:
        rc, out, err = await self._run([self._bin, "--version"])
        if rc != 0:
            return None
        m = _VERSION_RE.search(out + err)
        return m.group(1) if m else out.strip() or None

    # -- port
    async def status(self) -> TunnelStatus:
        running = self._pid() is not None
        active = False
        if running:
            try:
                active = self.ingress_path.read_text(encoding="utf-8") == self._render(True)
            except OSError:
                active = False
        conns = 0
        if running:
            try:
                conns = self._log.read_text(errors="replace").count("Registered tunnel connection")
            except OSError:
                pass
        return TunnelStatus(cloudflared_version=await self._version(),
                            process_running=running, ingress_active=active, connections=conns)

    async def start(self) -> None:
        if self._pid() is not None:
            return
        if await self._version() is None:
            raise TunnelError("cloudflared binary not usable", bin=self._bin)
        if self._cred is None or not self._cred.is_file():
            raise TunnelError("tunnel credentials file missing")
        self._write_ingress(True)
        argv = [self._bin, "tunnel", "--config", str(self.ingress_path), "--no-autoupdate",
                "run", "--cred-file", str(self._cred), self._name]
        fd = os.open(self._log, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o640)
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv, stdin=asyncio.subprocess.DEVNULL, stdout=fd, stderr=fd,
                start_new_session=True)
        except OSError as e:
            raise TunnelError(f"cannot start cloudflared: {e.strerror}") from e
        finally:
            os.close(fd)
        self._pidfile.write_text(str(proc.pid), encoding="utf-8")
        await asyncio.sleep(0.2)
        if proc.returncode is not None:
            self._pidfile.unlink(missing_ok=True)
            raise TunnelError("cloudflared exited immediately", rc=proc.returncode)

    async def stop(self) -> None:
        pid = self._pid()
        if pid is None:
            self._pidfile.unlink(missing_ok=True)
            return
        os.kill(pid, signal.SIGTERM)
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self._grace
        while pid_alive(pid) and loop.time() < deadline:
            await asyncio.sleep(0.05)
        if pid_alive(pid):
            os.kill(pid, signal.SIGKILL)
        self._pidfile.unlink(missing_ok=True)

    async def disable_ingress(self, hostname: str) -> None:
        """Kill switch: write catch-all-only ingress, stop the process (hostname no longer reaches csb)."""
        self._write_ingress(False)
        await self.stop()

    async def enable_ingress(self, hostname: str) -> None:
        await self.stop()
        await self.start()

    async def setup(self, tunnel_name: str, hostname: str, local_port: int) -> None:
        if await self._version() is None:
            raise TunnelError("cloudflared binary not usable", bin=self._bin)
        if self._cred is None or not self._cred.is_file():
            raise TunnelError("tunnel credentials file missing")
        self._write_ingress(True)
        rc, _, err = await self._run([self._bin, "tunnel", "route", "dns", tunnel_name, hostname])
        if rc != 0:
            raise TunnelError(f"cloudflared route dns failed: {err.strip()[:300]}", rc=rc)
