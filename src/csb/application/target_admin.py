"""Target admin: install/uninstall/status/plan of csb-gate + gate.conf + authorized_keys on a target."""
from __future__ import annotations

import secrets
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from csb.errors import AliasNotAllowedError, TicketError
from csb.events import TicketKeyRotated
from csb.ports import Clock, EventBus, TargetInstaller, TicketMinter

_PLAN_KEY = "0" * 64  # placeholder: plan() text never contains a real key


@dataclass(frozen=True, slots=True)
class TargetPayload:
    gate_script: str
    authorized_line: str
    gate_conf: str


class TargetAdmin:
    """`payload(alias)` renders the artefacts (composition: generators.gate/authorized_keys). Confirmation lives in the
    installer's constructor callback (UserAbortError unless True)."""

    def __init__(self, *, installer: TargetInstaller, aliases: Callable[[], set[str]],
                 payload: Callable[[str], TargetPayload], minter: TicketMinter | None = None,
                 bus: EventBus | None = None, clock: Clock | None = None) -> None:
        self._inst, self._aliases, self._payload = installer, aliases, payload
        self._minter, self._bus, self._clock = minter, bus, clock

    async def _rotated(self, alias: str) -> None:
        if self._bus is not None and self._clock is not None:
            await self._bus.publish(TicketKeyRotated(at=self._clock.now(), alias=alias, action="rotated"))

    def _check(self, alias: str) -> None:
        if alias not in self._aliases():
            raise AliasNotAllowedError(f"alias {alias!r} is not configured", alias=alias)

    def plan(self, alias: str, *, via: str) -> str:
        self._check(alias)
        p = self._payload(alias)
        kw: dict[str, Any] = {"ticket_key": _PLAN_KEY} if self._minter is not None else {}
        return self._inst.plan(alias, p.gate_script, p.authorized_line, p.gate_conf, via_user_ssh=via, **kw)

    async def install(self, alias: str, *, via: str, dry_run: bool = False, new_key: bool = False) -> str:
        """dry_run => returns the plan text, no ssh. Otherwise installs and returns the plan that was confirmed.
        H1: a ticket key is generated (TicketMinter.rotate) and pushed on the first install (target reports no key) or `new_key`;
        otherwise the existing key is left untouched."""
        text = self.plan(alias, via=via)
        if dry_run:
            return text
        p = self._payload(alias)
        kw: dict[str, Any] = {}
        if self._minter is not None and (new_key or not (await self._inst.status(alias, via_user_ssh=via)).get("ticket_key")):
            kw["ticket_key"] = secrets.token_hex(32)
        await self._inst.install(alias, p.gate_script, p.authorized_line, p.gate_conf, via_user_ssh=via, **kw)
        if kw and self._minter is not None:
            self._minter.rotate(alias, kw["ticket_key"])  # A9: target first, local second
            await self._rotated(alias)
        return text

    async def rotate_ticket_key(self, alias: str, *, via: str) -> None:
        """H1: new key -> target (confirmation in the installer) -> TicketKeyRotated. Needs the owner's own ssh access (`via`).
        Target first, local second (A9)."""
        self._check(alias)
        if self._minter is None:
            raise TicketError("ticket minter not configured", alias=alias)
        key = secrets.token_hex(32)
        await self._inst.rotate_ticket_key(alias, key, via_user_ssh=via)  # target first (declined/failed => local key unchanged)
        self._minter.rotate(alias, key)
        await self._rotated(alias)

    async def prune_backups(self, alias: str, *, via: str, keep: int = 1, dry_run: bool = False) -> Sequence[str]:
        self._check(alias)
        return await self._inst.prune_backups(alias, keep, via_user_ssh=via, dry_run=dry_run)

    async def uninstall(self, alias: str, *, via: str) -> None:
        self._check(alias)
        await self._inst.uninstall(alias, via_user_ssh=via)

    async def status(self, alias: str, *, via: str) -> Mapping[str, Any]:
        self._check(alias)
        return await self._inst.status(alias, via_user_ssh=via)
