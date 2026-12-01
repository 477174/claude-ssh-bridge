"""`DaemonControl` adapter: the running (service-user) daemon over its control socket (root is an allowed peer).

Passphrase / TOTP codes travel only in one JSON line on the 0600 socket; never logged, never in errors.
`start_unlocked` (Amendment 11): vault absent -> `create_vault(config_path, passphrase)` (the secrets_admin.create_vault use case, injected
by composition; run in a child process AS THE SERVICE USER so the vault files are owned by it) -> start the unit -> unlock over the socket.
Vault present -> start the unit when down, then unlock.
"""
from __future__ import annotations

import asyncio
import concurrent.futures
import os
import pwd
import subprocess
import time
import tomllib
from collections.abc import Awaitable, Callable, Sequence
from pathlib import Path
from typing import Any, TypeVar

from csb.adapters.control_socket import control_request, unlock_request
from csb.errors import CsbError, SetupBlockedError
from csb.ports import PendingConsent

CONTROL_SOCKET_NAME = "control.sock"  # == composition.CONTROL_SOCKET_NAME (adapters cannot import composition)
START_WAIT_S = 15.0
CreateVault = Callable[[Path, str], None]  # (config_path, passphrase); idempotent (no-op when the vault exists); raises CsbError
_T = TypeVar("_T")


def run_sync(coro: Awaitable[_T]) -> _T:
    """Run a coroutine from sync code, also when an event loop is already running (then in a helper thread)."""
    async def _w() -> _T:
        return await coro
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(_w())
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as ex:
        return ex.submit(asyncio.run, _w()).result()


def service_state_dir(user: str) -> Path:
    return Path(pwd.getpwnam(user).pw_dir) / ".local" / "state" / "csb"


def service_user_of(config_path: Path) -> str:
    try:
        return str(tomllib.loads(Path(config_path).read_text()).get("server", {}).get("service_user", "csb"))
    except (OSError, ValueError):
        return "csb"


def run_as_user(user: str, fn: Callable[..., None], *args: Any) -> None:
    """Run `fn(*args)` in a forked child with the privileges of `user` (root caller). Only the exception text comes back (never args)."""
    pw = pwd.getpwnam(user)
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:  # child
        code, msg = 0, b""
        try:
            os.close(r)
            os.initgroups(pw.pw_name, pw.pw_gid)
            os.setgid(pw.pw_gid)
            os.setuid(pw.pw_uid)
            os.environ.update(HOME=pw.pw_dir, USER=pw.pw_name, LOGNAME=pw.pw_name)
            fn(*args)
        except BaseException as e:  # noqa: BLE001 - reported to the parent
            code, msg = 1, f"{type(e).__name__}: {e}".encode()[:500]
        try:
            os.write(w, msg)
        finally:
            os._exit(code)
    os.close(w)
    with os.fdopen(r, "rb") as f:
        msg = f.read()
    _, status = os.waitpid(pid, 0)
    if status != 0:
        raise CsbError(msg.decode(errors="replace") or "child failed")


def socket_for_config(config_path: Path) -> Path:
    """<service user home>/.local/state/csb/run/control.sock (same layout as composition.control_socket_path); never root's home."""
    user = service_user_of(config_path)
    try:
        return service_state_dir(user) / "run" / CONTROL_SOCKET_NAME
    except KeyError:
        raise SetupBlockedError(f"service user {user!r} does not exist", step="daemon", fix_hint="run the service_user step first") from None


class SocketDaemonControl:
    def __init__(self, config_path: Path, *, timeout_s: float = 10.0, socket_path: Path | None = None,
                 create_vault: CreateVault | None = None) -> None:
        self._cfg, self._sock, self._timeout, self._create = Path(config_path), socket_path, timeout_s, create_vault

    @property
    def _path(self) -> Path:
        return self._sock or socket_for_config(self._cfg)

    async def _call(self, op: str, args: dict[str, Any] | None = None) -> Any:
        try:
            reply = await control_request(self._path, op, args, timeout_s=self._timeout)
        except (OSError, TimeoutError) as e:
            raise SetupBlockedError("daemon not reachable", step="daemon", fix_hint="start it: sudo -u csb systemctl --user start csb") from e
        return self._data(reply)

    async def op(self, name: str, args: dict[str, Any] | None = None) -> Any:
        """Any control op (SetupHost reads/mutates daemon state through this)."""
        return await self._call(name, args)

    @staticmethod
    def _data(reply: dict[str, Any]) -> Any:
        if reply.get("ok"):
            return reply.get("data")
        err = reply.get("error") or {}
        raise CsbError(str(err.get("message") or "daemon error"), daemon_code=err.get("code"))

    def reachable(self) -> bool:
        async def go() -> bool:
            try:
                await control_request(self._path, "status", timeout_s=self._timeout)
            except (OSError, TimeoutError, ValueError, SetupBlockedError):  # no service user yet (fresh host) = not reachable, not an error
                return False
            return True
        return run_sync(go())

    def locked(self) -> bool:
        st = run_sync(self._call("status"))
        return (st or {}).get("vault") != "UNLOCKED"

    def _start_unit(self) -> None:
        user = service_user_of(self._cfg)
        pw = pwd.getpwnam(user)
        env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": pw.pw_dir, "XDG_RUNTIME_DIR": f"/run/user/{pw.pw_uid}"}
        argv = ["setpriv", f"--reuid={pw.pw_uid}", f"--regid={pw.pw_gid}", "--init-groups", "--inh-caps=-all", "--bounding-set=-all",
                "--no-new-privs", "systemctl", "--user", "start", "csb.service"]
        r = subprocess.run(argv, env=env, capture_output=True, timeout=60, check=False)  # noqa: S603 - argv, no shell
        if r.returncode != 0:
            raise SetupBlockedError("could not start the csb unit: " + r.stderr.decode(errors="replace").strip()[-200:], step="daemon",
                                    fix_hint=f"as {user}: systemctl --user start csb.service")

    async def start_unlocked(self, passphrase: str) -> None:
        """No vault -> create it (first-run use case) first; start the unit when down; unlock. Idempotent."""
        if self._create is not None:
            await asyncio.to_thread(self._create, self._cfg, passphrase)  # no-op when the vault exists
        if not await asyncio.to_thread(self.reachable):
            await asyncio.to_thread(self._start_unit)
            end = time.monotonic() + START_WAIT_S
            while not await asyncio.to_thread(self.reachable):
                if time.monotonic() > end:
                    raise SetupBlockedError("daemon did not come up", step="daemon", fix_hint="journalctl --user -u csb (as the service user)")
                await asyncio.sleep(0.3)
        st = await self._call("status")
        if st.get("vault_present") is False:
            raise SetupBlockedError("no vault yet", step="daemon", fix_hint="run `csb secrets encrypt` as the service user")
        self._data(await unlock_request(self._path, passphrase))

    async def enrol_totp(self) -> str:
        return str((await self._call("totp_enroll"))["otpauth_uri"])

    async def confirm_totp(self, code: str) -> None:
        if not (await self._call("totp_confirm", {"code": code}) or {}).get("confirmed"):
            raise CsbError("TOTP code rejected", daemon_code="totp_invalid")

    async def pending_consents(self) -> Sequence[PendingConsent]:
        rows = await self._call("consents") or []
        return [PendingConsent(str(r["code"]), str(r.get("client_name") or r.get("client_id", "")), r.get("remote_addr")) for r in rows]

    async def decide_consent(self, consent_request_id: str, approve: bool) -> None:
        await self._call("consent" if approve else "consent_deny", {"code": consent_request_id})
