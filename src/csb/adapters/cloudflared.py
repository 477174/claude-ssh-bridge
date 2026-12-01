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


def shred(path: Path) -> bool:
    """Best-effort secure delete: overwrite with zeros, fsync, unlink. True if a file was removed."""
    try:
        size = path.stat().st_size
        fd = os.open(path, os.O_WRONLY)
        try:
            os.write(fd, b"\0" * size)
            os.fsync(fd)
        finally:
            os.close(fd)
    except FileNotFoundError:
        return False
    except OSError:
        pass  # still try to unlink
    try:
        path.unlink()
    except FileNotFoundError:
        return False
    return True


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
        credential_source: Callable[[], bytes] | None = None,
    ) -> None:
        """credential_source (H14): returns the decrypted credential JSON (vault); when set, `credentials_file`
        must be on tmpfs: written 0600 at start(), shredded at stop()/disable_ingress()/destroy_credential()."""
        self._source = credential_source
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

    def _materialize(self) -> None:
        """Write the credential from the configured source to the tmpfs file (dir 0700, file 0600, never pre-existing)."""
        assert self._cred is not None and self._source is not None
        data = self._source()  # a CsbError from the source => start refused
        self._cred.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self._cred.parent, 0o700)
        shred(self._cred)
        fd = os.open(self._cred, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, data)
        finally:
            os.close(fd)

    def destroy_credential(self) -> bool:
        """Panic: shred csb's credential copy (tmpfs or configured file). Never touches other copies."""
        return self._cred is not None and shred(self._cred)

    async def create_with_cert(self, name: str, cert: Path) -> tuple[str, bytes]:
        """cert.pem rotation step 1: `tunnel create` into a private temp dir; returns (tunnel_id, credential JSON)."""
        import json
        import shutil
        import tempfile
        tmp = Path(tempfile.mkdtemp(prefix="csb-cred-"))
        out = tmp / "cred.json"
        try:
            rc, _o, err = await self._run([self._bin, "--origincert", str(cert), "tunnel", "create",
                                          "--cred-file", str(out), name])
            if rc != 0 or not out.is_file():
                raise TunnelError(f"cloudflared tunnel create failed: {err.strip()[:300]}", rc=rc)
            data = out.read_bytes()
            return str(json.loads(data)["TunnelID"]), data
        except (ValueError, KeyError) as e:
            raise TunnelError("cloudflared produced an unreadable credential file") from e
        finally:
            shred(out)
            shutil.rmtree(tmp, ignore_errors=True)

    async def route_dns_overwrite(self, name: str, hostname: str, cert: Path) -> None:
        rc, _, err = await self._run([self._bin, "--origincert", str(cert), "tunnel", "route", "dns",
                                      "--overwrite-dns", name, hostname])
        if rc != 0:
            raise TunnelError(f"cloudflared route dns failed: {err.strip()[:300]}", rc=rc)

    async def delete_tunnel(self, name: str, cert: Path) -> None:
        rc, _, err = await self._run([self._bin, "--origincert", str(cert), "tunnel", "delete", "-f", name])
        if rc != 0:
            raise TunnelError(f"cloudflared tunnel delete failed: {err.strip()[:300]}", rc=rc)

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
        if self._cred is not None and self._source is not None:
            self._materialize()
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
            if self._source is not None:
                self.destroy_credential()
            raise TunnelError(f"cannot start cloudflared: {e.strerror}") from e
        finally:
            os.close(fd)
        self._pidfile.write_text(str(proc.pid), encoding="utf-8")
        await asyncio.sleep(0.2)
        if proc.returncode is not None:
            self._pidfile.unlink(missing_ok=True)
            if self._source is not None:
                self.destroy_credential()
            raise TunnelError("cloudflared exited immediately", rc=proc.returncode)

    async def stop(self) -> None:
        try:
            await self._stop_process()
        finally:
            if self._source is not None:  # H14: the tmpfs copy lives only while ON
                self.destroy_credential()

    async def _stop_process(self) -> None:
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
