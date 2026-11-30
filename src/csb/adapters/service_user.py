"""`ServiceUserManager` adapter: dedicated unprivileged service user (Linux useradd / macOS sysadminctl), always behind
explicit confirmation (`confirm(plan)`); privileges via `sudo -n` (never prompts)."""
from __future__ import annotations

import os
import pwd
import re
import sys
from collections.abc import Awaitable, Callable

from csb.adapters.ssh_openssh import run_capped
from csb.errors import CsbError, UserAbortError

_NAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
_TIMEOUT_S = 60
_MAX_OUT = 65536


def create_argv(name: str, platform: str = sys.platform, uid: int | None = None) -> list[str]:
    """Root (uid 0) runs the tool directly; otherwise `sudo -n`."""
    pre = [] if (os.geteuid() if uid is None else uid) == 0 else ["sudo", "-n"]
    if not _NAME_RE.match(name):
        raise CsbError(f"invalid service user name {name!r}")
    if platform.startswith("linux"):
        return [*pre, "useradd", "--system", "--create-home", "--shell", "/usr/sbin/nologin", name]
    if platform == "darwin":
        return [*pre, "sysadminctl", "-addUser", name, "-shell", "/usr/bin/false", "-home", "/var/empty"]
    raise CsbError(f"creating a service user is not supported on {platform}")


class OsServiceUserManager:
    def __init__(self, confirm: Callable[[str], Awaitable[bool]], *, platform: str = sys.platform) -> None:
        self._confirm, self._platform = confirm, platform

    def exists(self, name: str) -> bool:
        try:
            pwd.getpwnam(name)
        except KeyError:
            return False
        return True

    def plan_create(self, name: str) -> str:
        return "create service user by running: " + " ".join(create_argv(name, self._platform))

    async def create(self, name: str) -> None:
        argv = create_argv(name, self._platform)
        if not await self._confirm(self.plan_create(name)):
            raise UserAbortError("service user creation declined")
        try:
            rc, _out, err, _t, _ms = await run_capped(argv, timeout_s=_TIMEOUT_S, max_bytes=_MAX_OUT)
        except (TimeoutError, FileNotFoundError, OSError) as e:
            raise CsbError(f"cannot create service user {name!r}: {type(e).__name__}") from None
        if rc != 0:
            raise CsbError(f"creating service user {name!r} failed (rc={rc}): {err.decode(errors='replace').strip()[:200]}")
