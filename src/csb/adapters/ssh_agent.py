"""H14 private ssh-agent: `ssh-agent -a <sock> -t <lifetime> -D`, key fed to `ssh-add -` on stdin (never on disk)."""
from __future__ import annotations

import os
import subprocess
import time
from pathlib import Path

from csb.errors import SshError


class OpenSshAgent:
    def __init__(self, runtime_dir: Path, *, agent_bin: str = "ssh-agent", add_bin: str = "ssh-add",
                 start_timeout_s: float = 5.0) -> None:
        self._dir = Path(runtime_dir)
        self._bin, self._add, self._timeout = agent_bin, add_bin, start_timeout_s
        self._proc: subprocess.Popen[bytes] | None = None

    @property
    def _sock(self) -> Path:
        return self._dir / "agent.sock"

    @property
    def socket_path(self) -> str | None:
        return str(self._sock) if self._proc is not None and self._proc.poll() is None else None

    def start(self, key: bytes, lifetime_s: int) -> str:
        self.stop()
        self._dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self._dir, 0o700)
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
        try:
            self._proc = subprocess.Popen([self._bin, "-a", str(self._sock), *(["-t", str(int(lifetime_s))] if lifetime_s > 0 else []), "-D"],
                                          stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                          stderr=subprocess.DEVNULL, env=env, close_fds=True)
        except OSError:
            raise SshError("cannot start ssh-agent") from None
        deadline = time.monotonic() + self._timeout
        while not self._sock.exists():
            if self._proc.poll() is not None or time.monotonic() > deadline:
                self.stop()
                raise SshError("ssh-agent did not come up")
            time.sleep(0.02)
        os.chmod(self._sock, 0o600)
        k = key if key.endswith(b"\n") else key + b"\n"
        try:
            r = subprocess.run([self._add, "-"], input=k, capture_output=True, timeout=10,
                               env={**env, "SSH_AUTH_SOCK": str(self._sock)}, check=False)
        except (OSError, subprocess.TimeoutExpired):
            self.stop()
            raise SshError("ssh-add failed") from None
        if r.returncode != 0:
            self.stop()
            raise SshError("ssh-add rejected the key")  # stderr deliberately not echoed
        return str(self._sock)

    def stop(self) -> None:
        p, self._proc = self._proc, None
        if p is not None and p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
        self._sock.unlink(missing_ok=True)  # also clears a stale socket after a crash
