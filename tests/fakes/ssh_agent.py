"""SshAgent fake: records the key it was handed; no processes, no files."""
from __future__ import annotations

from csb.errors import SshError


class FakeSshAgent:
    def __init__(self, sock: str = "/run/csb-fake/agent.sock", *, fail: bool = False) -> None:
        self._sock_cfg, self._fail = sock, fail
        self._sock: str | None = None
        self.key: bytes | None = None
        self.lifetime_s: int | None = None
        self.stops = 0

    @property
    def socket_path(self) -> str | None:
        return self._sock

    def start(self, key: bytes, lifetime_s: int) -> str:
        if self._fail:
            raise SshError("ssh-agent failed")
        self.key, self.lifetime_s, self._sock = key, lifetime_s, self._sock_cfg
        return self._sock_cfg

    def stop(self) -> None:
        self.stops += 1
        self.key, self._sock = None, None
