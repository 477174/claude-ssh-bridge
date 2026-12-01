"""Bridge on/off state (state.json via ConfigStore) and the SetBridgeState use case (`csb on|off`, idle auto-off)."""
from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from csb.errors import BridgeDisabledError, CsbError, PanicLockedError
from csb.events import BridgeDisabled, BridgeEnabled
from csb.ports import Clock, ConfigStore, EventBus, OAuthService, TunnelController


@dataclass(frozen=True, slots=True)
class BridgeStatus:
    enabled: bool
    panic_locked: bool
    key_revoked: bool = False
    unreadable: bool = False


class BridgeStateService:
    """Read side: evaluated per request (S17)."""

    def __init__(self, store: ConfigStore) -> None:
        self._store = store

    def view(self) -> BridgeStatus:
        s = self._store.read_state()
        unreadable = bool(s.get("unreadable"))
        return BridgeStatus(
            enabled=bool(s.get("enabled")) and not unreadable,
            panic_locked=bool(s.get("panic_locked")) or unreadable,
            key_revoked=bool(s.get("key_revoked")),
            unreadable=unreadable,
        )

    def ensure_serving(self) -> BridgeStatus:
        v = self.view()
        if v.panic_locked:
            raise PanicLockedError("panic lock set (or state unreadable); run `csb on --clear-panic`")
        if v.key_revoked:
            raise PanicLockedError("bridge key revoked; run `csb key rotate`")
        if not v.enabled:
            raise BridgeDisabledError("bridge is disabled; run `csb on`")
        return v


class SetBridgeState:
    """Write state first, then act on the tunnel, then publish (events follow persisted state)."""

    def __init__(self, *, store: ConfigStore, clock: Clock, bus: EventBus, tunnel: TunnelController,
                 hostname: str, cancel_pending: Callable[[str], Awaitable[None]],
                 oauth: OAuthService | None = None, revoke_grants_on_off: bool = False,
                 need_unlocked: Callable[[], None] | None = None) -> None:
        self._need_unlocked = need_unlocked
        self._store, self._clock, self._bus = store, clock, bus
        self._tunnel, self._hostname, self._cancel = tunnel, hostname, cancel_pending
        self._oauth, self._revoke_on_off = oauth, revoke_grants_on_off

    def _write(self, **changes: Any) -> None:
        s = {k: v for k, v in self._store.read_state().items() if k != "unreadable"}
        s.update(changes)
        self._store.write_state(s)

    async def enable(self, *, actor: str = "cli", clear_panic: bool = False) -> BridgeStatus:
        if self._need_unlocked is not None:
            self._need_unlocked()  # no vault / locked vault: never enable (defence in depth, server side)
        st = self._store.read_state()
        if (st.get("panic_locked") or st.get("unreadable")) and not clear_panic:
            raise PanicLockedError("panic lock set; use --clear-panic to resume")
        prev = dict(st)
        self._write(enabled=True, **({"panic_locked": False} if clear_panic else {}))
        try:
            await self._tunnel.enable_ingress(self._hostname)
        except CsbError:
            self._store.write_state({k: v for k, v in prev.items() if k != "unreadable"} | {"enabled": False})
            raise
        await self._bus.publish(BridgeEnabled(at=self._clock.now(), actor=actor))
        return BridgeStateService(self._store).view()

    async def disable(self, *, actor: str = "cli") -> BridgeStatus:
        self._write(enabled=False)
        await self._cancel("bridge disabled")
        err: CsbError | None = None
        if self._oauth is not None and self._revoke_on_off:
            try:
                await self._oauth.revoke_all("off", actor=actor)
            except Exception as e:  # noqa: BLE001
                err = CsbError(f"OAuth sessions not revoked on off: {e}")
        try:
            await self._tunnel.disable_ingress(self._hostname)
        except CsbError as e:
            err = err or e
        await self._bus.publish(BridgeDisabled(at=self._clock.now(), actor=actor))
        if err:
            raise err
        return BridgeStateService(self._store).view()
