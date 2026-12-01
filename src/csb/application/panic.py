"""Panic: persist lock first, then cut everything (executor, units, approvals, grants, ingress, tunnel). Never raises on partial failure."""
from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from csb.errors import CsbError, ExecutorUnavailableError
from csb.events import GrantsRevoked, PanicTriggered
from csb.ports import Clock, ConfigStore, EventBus, ExecutorControl, OAuthService, TunnelController

log = logging.getLogger("csb.panic")


@dataclass(frozen=True, slots=True)
class PanicReport:
    executor_off: bool
    grants_revoked: int
    ingress_disabled: bool
    warnings: tuple[str, ...]
    revocation_steps: tuple[str, ...]  # manual follow-ups for the operator
    tunnel_credential_destroyed: bool = False


class Panic:
    def __init__(self, *, store: ConfigStore, clock: Clock, bus: EventBus, tunnel: TunnelController, hostname: str,
                 cancel_pending: Callable[[str], Awaitable[None]], executor: ExecutorControl | None = None,
                 stop_executor_units: Callable[[], Awaitable[None]] | None = None, oauth: OAuthService | None = None,
                 destroy_credential: Callable[[], object] | None = None) -> None:
        self._store, self._clock, self._bus, self._tunnel, self._hostname = store, clock, bus, tunnel, hostname
        self._cancel, self._executor, self._stop_units, self._oauth = cancel_pending, executor, stop_executor_units, oauth
        self._destroy_cred = destroy_credential

    async def trigger(self, *, actor: str = "cli", keep_tunnel_credential: bool = False) -> PanicReport:
        s = {k: v for k, v in self._store.read_state().items() if k != "unreadable"}
        s.update(enabled=False, panic_locked=True)
        self._store.write_state(s)  # persisted first: a restarted server stays locked
        warnings: list[str] = []
        executor_off = ingress = True
        if self._executor is not None:
            try:
                await self._executor.set_on(False, reason="panic")
            except ExecutorUnavailableError:  # stopped/unreachable executor cannot run anything
                pass
            except Exception as e:  # noqa: BLE001
                executor_off = False
                warnings.append(f"executor not switched off (run `sudo csb panic`): {e}")
        if self._stop_units is not None:
            try:
                await self._stop_units()
            except Exception as e:  # noqa: BLE001
                warnings.append(f"executor units not stopped (run `sudo csb panic`): {e}")
        try:
            await self._cancel("panic")
        except Exception as e:  # noqa: BLE001
            warnings.append(f"cancel pending approvals: {e}")
        revoked = 0
        if self._oauth is not None:
            try:
                revoked = await self._oauth.revoke_all("panic", actor=actor)
            except Exception as e:  # noqa: BLE001
                warnings.append(f"OAuth sessions not revoked (run `csb revoke all`): {e}")
        try:
            await self._tunnel.disable_ingress(self._hostname)
        except CsbError as e:
            ingress = False
            warnings.append(f"tunnel ingress not disabled: {e}")
        try:  # H4: no running/restarted connector may re-attach (no network needed)
            await self._tunnel.stop()
        except Exception as e:  # noqa: BLE001
            ingress = False
            warnings.append(f"cloudflared not stopped: {e}")
        cred_gone = False
        if not keep_tunnel_credential and self._destroy_cred is not None:
            try:
                self._destroy_cred()
                cred_gone = True
                s.update(tunnel_credential_destroyed=True)
                self._store.write_state(s)  # `csb on` refuses until rotate-credential
            except Exception as e:  # noqa: BLE001
                warnings.append(f"tunnel credential copy not deleted: {e}")
        for w in warnings:
            log.warning("panic: %s", w)
        await self._bus.publish(GrantsRevoked(at=self._clock.now(), reason="panic", count=revoked))
        await self._bus.publish(PanicTriggered(at=self._clock.now(), actor=actor))
        steps = (
            "remove the connector in your MCP client",
            "disable or delete the identity application / access policy",
            "csb on --clear-panic when safe",
            *((("csb tunnel rotate-credential (required before `csb on`); delete other copies of the "
               "tunnel credential and cert.pem (`csb doctor` lists them)"),) if cred_gone else ()),
        )
        return PanicReport(executor_off, revoked, ingress, tuple(warnings), steps, cred_gone)
