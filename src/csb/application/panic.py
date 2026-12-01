"""Panic: persist lock first, then cut everything (approvals, ingress, key). Never raises on partial failure."""
from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass

from csb.errors import CsbError
from csb.events import PanicTriggered
from csb.ports import Clock, ConfigStore, EventBus, OAuthService, TunnelController

log = logging.getLogger("csb.panic")


@dataclass(frozen=True, slots=True)
class PanicReport:
    key_revoked: bool
    ingress_disabled: bool
    warnings: tuple[str, ...]
    revocation_steps: tuple[str, ...]  # manual follow-ups for the operator
    tunnel_credential_destroyed: bool = False


class Panic:
    def __init__(self, *, store: ConfigStore, clock: Clock, bus: EventBus, tunnel: TunnelController, hostname: str,
                 cancel_pending: Callable[[str], Awaitable[None]], revoke_key: Callable[[], None],
                 aliases: Iterable[str], oauth: OAuthService | None = None,
                 destroy_credential: Callable[[], object] | None = None,
                 destroy_tickets: Callable[[], None] | None = None,
                 stop_agent: Callable[[], None] | None = None,
                 lock_vault: Callable[[str], None] | None = None) -> None:
        self._store, self._clock, self._bus, self._tunnel, self._hostname = store, clock, bus, tunnel, hostname
        self._cancel, self._revoke, self._aliases = cancel_pending, revoke_key, tuple(aliases)
        self._oauth = oauth
        self._destroy_cred, self._destroy_tickets = destroy_credential, destroy_tickets
        self._stop_agent, self._lock_vault = stop_agent, lock_vault

    async def trigger(self, *, actor: str = "cli", keep_tunnel_credential: bool = False) -> PanicReport:
        s = {k: v for k, v in self._store.read_state().items() if k != "unreadable"}
        s.update(enabled=False, panic_locked=True, key_revoked=True)
        self._store.write_state(s)  # persisted first: a restarted server stays locked
        warnings: list[str] = []
        ingress = key = True
        try:
            await self._cancel("panic")
        except Exception as e:  # noqa: BLE001
            warnings.append(f"cancel pending approvals: {e}")
        if self._oauth is not None:
            try:
                await self._oauth.revoke_all("panic", actor=actor)
            except Exception as e:  # noqa: BLE001
                warnings.append(f"OAuth sessions not revoked (run `csb revoke all`): {e}")
        try:
            await self._tunnel.disable_ingress(self._hostname)
        except CsbError as e:
            ingress = False
            warnings.append(f"tunnel ingress not disabled: {e}")
        try:
            self._revoke()
        except Exception as e:  # noqa: BLE001
            key = False
            warnings.append(f"bridge key not revoked locally (flag still blocks use): {e}")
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
        # H1/H14: tickets, agent, vault (each best-effort; the persisted flags already block use)
        lock = self._lock_vault
        for what, fn in (("ticket keys", self._destroy_tickets), ("ssh agent", self._stop_agent),
                         ("vault", (lambda: lock("panic")) if lock is not None else None)):
            if fn is None:
                continue
            try:
                fn()
            except Exception as e:  # noqa: BLE001
                warnings.append(f"{what} not wiped: {e}")
        for w in warnings:
            log.warning("panic: %s", w)
        await self._bus.publish(PanicTriggered(at=self._clock.now(), actor=actor))
        steps = (
            *(f"csb target uninstall {a}" for a in self._aliases),
            "remove the connector in your MCP client",
            "disable or delete the identity application / access policy",
            "csb key rotate, then csb on --clear-panic when safe",
            *((("csb tunnel rotate-credential (required before `csb on`); delete other copies of the "
               "tunnel credential and cert.pem (`csb doctor` lists them)"),) if cred_gone else ()),
        )
        return PanicReport(key, ingress, tuple(warnings), steps, cred_gone)
