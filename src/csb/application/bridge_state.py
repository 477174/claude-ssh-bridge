"""Bridge on/off state (state.json via ConfigStore) and the SetBridgeState use case (daemon side of `csb on|off`, idle auto-off).
The executor ON switch is owner/root authority: the daemon never turns it on, it only checks it and may turn it OFF (fail-safe)."""
from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Literal

from csb.domain.boot import current_boot_id, same_boot
from csb.errors import BridgeDisabledError, CsbError, ExecutorUnavailableError, PanicLockedError
from csb.events import BridgeDisabled, BridgeEnabled, GrantsRevoked
from csb.ports import Clock, ConfigStore, EventBus, ExecutorControl, OAuthService, TunnelController

OffReason = Literal["off", "idle", "reboot"]


@dataclass(frozen=True, slots=True)
class BridgeStatus:
    enabled: bool
    panic_locked: bool
    unreadable: bool = False


class BridgeStateService:
    """Read side: evaluated per request (S17)."""

    def __init__(self, store: ConfigStore) -> None:
        self._store = store

    def view(self) -> BridgeStatus:
        s = self._store.read_state()
        unreadable = bool(s.get("unreadable"))
        return BridgeStatus(enabled=bool(s.get("enabled")) and not unreadable,
                            panic_locked=bool(s.get("panic_locked")) or unreadable, unreadable=unreadable)

    def ensure_serving(self) -> BridgeStatus:
        v = self.view()
        if v.panic_locked:
            raise PanicLockedError("panic lock set (or state unreadable); run `csb on --clear-panic`")
        if not v.enabled:
            raise BridgeDisabledError("bridge is disabled; run `csb on`")
        return v


class SetBridgeState:
    """Write state first, then act on the tunnel, then publish (events follow persisted state)."""

    def __init__(self, *, store: ConfigStore, clock: Clock, bus: EventBus, tunnel: TunnelController, hostname: str,
                 cancel_pending: Callable[[str], Awaitable[None]], executor: ExecutorControl | None = None,
                 oauth: OAuthService | None = None, revoke_on_off: bool = True, boot_id: Callable[[], str | None] = current_boot_id) -> None:
        self._boot_id = boot_id
        self._store, self._clock, self._bus = store, clock, bus
        self._tunnel, self._hostname, self._cancel = tunnel, hostname, cancel_pending
        self._executor, self._oauth, self._revoke_on_off = executor, oauth, revoke_on_off

    def _write(self, **changes: Any) -> None:
        s = {k: v for k, v in self._store.read_state().items() if k != "unreadable"}
        s.update(changes)
        self._store.write_state(s)

    async def enable(self, *, actor: str = "cli", clear_panic: bool = False) -> BridgeStatus:
        """Daemon side of `csb on`: the owner/root CLI has already turned the executor ON; refuse to go ON while it is not."""
        st = self._store.read_state()
        if (st.get("panic_locked") or st.get("unreadable")) and not clear_panic:
            raise PanicLockedError("panic lock set; use --clear-panic to resume")
        if st.get("tunnel_credential_destroyed"):  # H4: refuse before anything is switched on
            raise PanicLockedError("tunnel credential destroyed by panic; run `csb tunnel rotate-credential` first")
        if self._executor is not None and not (await self._executor.status()).on:  # ExecutorUnavailableError propagates: fail closed
            raise BridgeDisabledError("executor is OFF; run `csb on` as the owner or root")
        prev = dict(st)
        self._write(enabled=True, boot_id=self._boot_id(), **({"panic_locked": False} if clear_panic else {}))
        try:
            await self._tunnel.enable_ingress(self._hostname)
        except CsbError:
            self._store.write_state({k: v for k, v in prev.items() if k != "unreadable"} | {"enabled": False})
            raise
        await self._bus.publish(BridgeEnabled(at=self._clock.now(), actor=actor))
        return BridgeStateService(self._store).view()

    async def reset_on_new_boot(self, *, actor: str = "boot") -> bool:
        """Daemon start: ON recorded in another boot (or without boot id) => OFF + all grants revoked (reason "reboot"), regardless of revoke_on_off."""
        st = self._store.read_state()
        if not st.get("enabled") or same_boot(st.get("boot_id"), self._boot_id()):
            return False
        self._write(enabled=False, boot_id=None)
        n = 0
        if self._oauth is not None:
            n = await self._oauth.revoke_all("reboot", actor=actor)
        if self._executor is not None:
            try:
                await self._executor.set_on(False, reason="reboot")
            except CsbError:
                pass  # executor resets itself on its own start
        await self._bus.publish(BridgeDisabled(at=self._clock.now(), actor=actor))
        await self._bus.publish(GrantsRevoked(at=self._clock.now(), reason="reboot", count=n))
        return True

    async def disable(self, *, actor: str = "cli", reason: OffReason = "off") -> BridgeStatus:
        """Order: persist OFF, executor OFF, cancel approvals, tunnel down, revoke grants (iff revoke_on_off). Every step runs; first error re-raised."""
        self._write(enabled=False)
        errs: list[CsbError] = []

        async def step(fn: Callable[[], Awaitable[object]], what: str) -> object | None:
            try:
                return await fn()
            except ExecutorUnavailableError:  # executor down/stopped: no command can run, which is what OFF means
                return None
            except CsbError as e:
                errs.append(e)
            except Exception as e:  # noqa: BLE001
                errs.append(CsbError(f"{what} failed: {type(e).__name__}"))
            return None

        if self._executor is not None:
            await step(lambda: self._executor.set_on(False, reason=reason), "executor off")  # type: ignore[union-attr]
        await step(lambda: self._cancel("bridge disabled"), "cancel approvals")
        await step(lambda: self._tunnel.disable_ingress(self._hostname), "tunnel ingress off")
        revoked = 0
        if self._oauth is not None and self._revoke_on_off:
            n = await step(lambda: self._oauth.revoke_all(reason, actor=actor), "revoke grants")  # type: ignore[union-attr]
            revoked = int(n) if isinstance(n, int) else 0
        await self._bus.publish(BridgeDisabled(at=self._clock.now(), actor=actor))
        if self._oauth is not None and self._revoke_on_off:
            await self._bus.publish(GrantsRevoked(at=self._clock.now(), reason=reason, count=revoked))
        if errs:
            raise errs[0]
        return BridgeStateService(self._store).view()
