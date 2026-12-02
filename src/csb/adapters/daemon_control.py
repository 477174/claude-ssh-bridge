"""`DaemonControl` adapter: the running (service-user) daemon over its control socket (root is an allowed peer).

TOTP codes travel only in one JSON line on the 0600 socket; never logged, never in errors. Amendment 13: no vault, no passphrase, no unlock.
`enrol_totp` starts the daemon unit first when it is down (the seed file is written by the service user in its state dir, 0600)."""
from __future__ import annotations

import asyncio
import concurrent.futures
import os
import pwd
import subprocess
import time
import tomllib
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

from csb.adapters.control_socket import control_request
from csb.config.schema import EXECUTOR_SOCKET_PATH
from csb.errors import CsbError, SetupBlockedError

CONTROL_SOCKET_NAME = "control.sock"  # == composition.CONTROL_SOCKET_NAME (adapters cannot import composition)
START_WAIT_S = 15.0


def run_sync[T](coro: Awaitable[T]) -> T:
    """Run a coroutine from sync code, also when an event loop is already running (then in a helper thread)."""
    async def _w() -> T:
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
    """<executor.socket_path dir>/control.sock (same rule as composition.control_socket_path; the dir is reachable by root, the owner and the service user)."""
    try:
        raw = tomllib.loads(Path(config_path).read_text()).get("executor", {}).get("socket_path", EXECUTOR_SOCKET_PATH)
    except (OSError, ValueError):
        raw = EXECUTOR_SOCKET_PATH
    return Path(str(raw)).parent / CONTROL_SOCKET_NAME


class SocketDaemonControl:
    def __init__(self, config_path: Path, *, timeout_s: float = 10.0, socket_path: Path | None = None) -> None:
        self._cfg, self._sock, self._timeout = Path(config_path), socket_path, timeout_s

    @property
    def _path(self) -> Path:
        return self._sock or socket_for_config(self._cfg)

    async def _call(self, op: str, args: dict[str, Any] | None = None) -> Any:
        try:
            reply = await control_request(self._path, op, args, timeout_s=self._timeout)
        except (OSError, TimeoutError) as e:
            raise SetupBlockedError("daemon not reachable", step="daemon", fix_hint="start it: sudo -u csb systemctl --user start csb.service") from e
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

    def _start_unit(self) -> None:
        user = service_user_of(self._cfg)
        pw = pwd.getpwnam(user)
        env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": pw.pw_dir, "XDG_RUNTIME_DIR": f"/run/user/{pw.pw_uid}"}
        argv = ["setpriv", f"--reuid={pw.pw_uid}", f"--regid={pw.pw_gid}", "--init-groups", "--inh-caps=-all", "--bounding-set=-all",
                "--no-new-privs", "systemctl", "--user", "start", "csb.service"]
        r = subprocess.run(argv, env=env, capture_output=True, timeout=60, check=False)
        if r.returncode != 0:
            raise SetupBlockedError("could not start the csb unit: " + r.stderr.decode(errors="replace").strip()[-200:], step="daemon",
                                    fix_hint=f"as {user}: systemctl --user start csb.service")

    def _systemctl(self, verb: str) -> None:
        user = service_user_of(self._cfg)
        pw = pwd.getpwnam(user)
        env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": pw.pw_dir, "XDG_RUNTIME_DIR": f"/run/user/{pw.pw_uid}"}
        argv = ["setpriv", f"--reuid={pw.pw_uid}", f"--regid={pw.pw_gid}", "--init-groups", "--inh-caps=-all", "--bounding-set=-all",
                "--no-new-privs", "systemctl", "--user", verb, "csb.service"]
        r = subprocess.run(argv, env=env, capture_output=True, timeout=60, check=False)
        if r.returncode != 0:
            raise SetupBlockedError(f"could not {verb} the csb unit: " + r.stderr.decode(errors="replace").strip()[-200:], step="totp",
                                    fix_hint=f"as {user}: systemctl --user {verb} csb.service")

    def _unit_failing(self) -> str | None:
        """Why the unit is not coming up (failed / crash-looping), None while it is still starting normally."""
        try:
            user = service_user_of(self._cfg)
            pw = pwd.getpwnam(user)
            env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": pw.pw_dir, "XDG_RUNTIME_DIR": f"/run/user/{pw.pw_uid}"}
            argv = ["setpriv", f"--reuid={pw.pw_uid}", f"--regid={pw.pw_gid}", "--init-groups", "--inh-caps=-all", "--bounding-set=-all",
                    "--no-new-privs", "systemctl", "--user", "show", "csb.service", "-p", "ActiveState,NRestarts,Result"]
            out = subprocess.run(argv, env=env, capture_output=True, timeout=10, check=False).stdout.decode(errors="replace")
        except (OSError, KeyError, subprocess.SubprocessError):
            return None
        kv = dict(ln.split("=", 1) for ln in out.splitlines() if "=" in ln)
        if kv.get("ActiveState") == "failed" or int(kv.get("NRestarts", "0") or 0) >= 2:
            return f"state={kv.get('ActiveState')} result={kv.get('Result')} restarts={kv.get('NRestarts')}"
        return None

    async def stop(self) -> None:
        """Migration step 1: stop the daemon (and with it the tunnel). No-op when it is not running."""
        if await asyncio.to_thread(self.reachable):
            await asyncio.to_thread(self._systemctl, "stop")

    async def ensure_up(self) -> None:
        if await asyncio.to_thread(self.reachable):
            return
        await asyncio.to_thread(self._systemctl, "start")
        end = time.monotonic() + START_WAIT_S
        while not await asyncio.to_thread(self.reachable):
            why = await asyncio.to_thread(self._unit_failing)
            if why:
                raise SetupBlockedError(f"daemon crashed on start ({why})", step="totp", fix_hint="journalctl --user -u csb (as the service user)")
            if time.monotonic() > end:
                raise SetupBlockedError("daemon did not come up", step="totp", fix_hint="journalctl --user -u csb (as the service user)")
            await asyncio.sleep(0.3)

    async def enrol_totp(self) -> str:
        await self.ensure_up()
        return str((await self._call("totp_enroll"))["otpauth_uri"])

    async def confirm_totp(self, code: str) -> None:
        if not (await self._call("totp_confirm", {"code": code}) or {}).get("confirmed"):
            raise CsbError("TOTP code rejected", daemon_code="totp_invalid")
