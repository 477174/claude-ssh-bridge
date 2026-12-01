"""`DaemonControl` adapter: the running (service-user) daemon over its control socket (root is an allowed peer).

Passphrase / TOTP codes travel only in one JSON line on the 0600 socket; never logged, never in errors.
`start_unlocked`: FIRST_RUN_OP is the seam for the vault-creation op of feat/on-first-run (not on the remote when this was
written: STUDY-SETUP §11). While it is None the adapter can only unlock an existing vault and raises SetupBlockedError when
there is none.
"""
from __future__ import annotations

import asyncio
import concurrent.futures
import pwd
import tomllib
from collections.abc import Awaitable, Sequence
from pathlib import Path
from typing import Any, TypeVar

from csb.adapters.control_socket import control_request, unlock_request
from csb.errors import CsbError, SetupBlockedError
from csb.ports import PendingConsent

CONTROL_SOCKET_NAME = "control.sock"  # == composition.CONTROL_SOCKET_NAME (adapters cannot import composition)
FIRST_RUN_OP: str | None = None  # TODO(on-first-run): name of the control op that creates the vault from the passphrase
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


def socket_for_config(config_path: Path) -> Path:
    """<service user home>/.local/state/csb/run/control.sock (same layout as composition.control_socket_path); never root's home."""
    user = "csb"
    try:
        user = str(tomllib.loads(Path(config_path).read_text()).get("server", {}).get("service_user", user))
    except (OSError, ValueError):
        pass
    try:
        return service_state_dir(user) / "run" / CONTROL_SOCKET_NAME
    except KeyError:
        raise SetupBlockedError(f"service user {user!r} does not exist", step="daemon", fix_hint="run the service_user step first") from None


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
            raise SetupBlockedError("daemon not reachable", step="daemon", fix_hint="start it: sudo -u csb systemctl --user start csb") from e
        return self._data(reply)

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
            except (OSError, TimeoutError, ValueError):
                return False
            return True
        return run_sync(go())

    def locked(self) -> bool:
        st = run_sync(self._call("status"))
        return (st or {}).get("vault") != "UNLOCKED"

    async def start_unlocked(self, passphrase: str) -> None:
        st = await self._call("status")
        has_vault = "vault" in (st or {})
        if not has_vault:
            if FIRST_RUN_OP is None:
                raise SetupBlockedError("no vault yet and first-run vault creation is not wired", step="daemon",
                                        fix_hint="update csb (needs the first-run vault creation) or run `csb secrets encrypt` as the service user")
            self._data(await control_request(self._path, FIRST_RUN_OP, {"passphrase": passphrase}, timeout_s=30.0))
            return
        self._data(await unlock_request(self._path, passphrase))

    async def enrol_totp(self) -> str:
        return str((await self._call("totp_enroll"))["otpauth_uri"])

    async def confirm_totp(self, code: str) -> None:
        if not (await self._call("totp_confirm", {"code": code}) or {}).get("confirmed"):
            raise CsbError("TOTP code rejected", daemon_code="totp_invalid")

    async def pending_consents(self) -> Sequence[PendingConsent]:
        rows = await self._call("consents") or []
        # ip: the control op does not expose the client IP (STUDY-SETUP §11.3) -> None
        return [PendingConsent(str(r["code"]), str(r.get("client_name") or r.get("client_id", "")), r.get("ip")) for r in rows]

    async def decide_consent(self, consent_request_id: str, approve: bool) -> None:
        await self._call("consent" if approve else "consent_deny", {"code": consent_request_id})
