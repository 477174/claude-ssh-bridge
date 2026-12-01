"""Target admin: install/uninstall/status/plan of csb-gate + gate.conf + authorized_keys on a target."""
from __future__ import annotations

import secrets
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

from csb.errors import AliasNotAllowedError, TicketError
from csb.events import TicketKeyRotated
from csb.ports import Clock, EventBus, TargetInstaller, TicketMinter

_PLAN_KEY = "0" * 64  # placeholder: plan() text never contains a real key


@dataclass(frozen=True, slots=True)
class TargetPayload:
    gate_script: str
    authorized_line: str
    gate_conf: str


class TicketKeySource(Protocol):
    """Root CLI -> unlocked daemon (control socket): fresh key only for a root peer; stored in the vault on commit (D4)."""
    async def new(self, alias: str) -> str: ...
    async def commit(self, alias: str) -> None: ...
    async def abort(self, alias: str) -> None: ...


class TargetAdmin:
    """`payload(alias)` renders the artefacts (composition: generators.gate/authorized_keys). Confirmation lives in the
    installer's constructor callback (UserAbortError unless True)."""

    def __init__(self, *, installer: TargetInstaller, aliases: Callable[[], set[str]],
                 payload: Callable[[str], TargetPayload], minter: TicketMinter | None = None,
                 bus: EventBus | None = None, clock: Clock | None = None, key_source: TicketKeySource | None = None) -> None:
        self._inst, self._aliases, self._payload = installer, aliases, payload
        self._minter, self._bus, self._clock, self._ks = minter, bus, clock, key_source
        self._tickets = minter is not None or key_source is not None

    async def _push_key(self, alias: str, push: Callable[[str], Awaitable[None]]) -> None:
        """New key -> target (`push`) -> local commit (A9: target first). With a key source the daemon owns the vault: key from
        it, commit after the push succeeded, abort when it did not."""
        if self._ks is None:
            key = secrets.token_hex(32)
            await push(key)
            assert self._minter is not None
            self._minter.rotate(alias, key)
        else:
            key = await self._ks.new(alias)
            try:
                await push(key)
            except BaseException:
                await self._ks.abort(alias)
                raise
            await self._ks.commit(alias)
        await self._rotated(alias)

    async def _rotated(self, alias: str) -> None:
        if self._bus is not None and self._clock is not None:
            await self._bus.publish(TicketKeyRotated(at=self._clock.now(), alias=alias, action="rotated"))

    def _check(self, alias: str) -> None:
        if alias not in self._aliases():
            raise AliasNotAllowedError(f"alias {alias!r} is not configured", alias=alias)

    def plan(self, alias: str, *, via: str) -> str:
        self._check(alias)
        p = self._payload(alias)
        kw: dict[str, Any] = {"ticket_key": _PLAN_KEY} if self._tickets else {}
        return self._inst.plan(alias, p.gate_script, p.authorized_line, p.gate_conf, via_user_ssh=via, **kw)

    async def install(self, alias: str, *, via: str, dry_run: bool = False, new_key: bool = False) -> str:
        """dry_run => returns the plan text, no ssh. Otherwise installs and returns the plan that was confirmed.
        H1: a ticket key is generated (TicketMinter.rotate) and pushed on the first install (target reports no key) or `new_key`;
        otherwise the existing key is left untouched."""
        text = self.plan(alias, via=via)
        if dry_run:
            return text
        p = self._payload(alias)
        if self._tickets and (new_key or not (await self._inst.status(alias, via_user_ssh=via)).get("ticket_key")):
            async def push(key: str) -> None:
                await self._inst.install(alias, p.gate_script, p.authorized_line, p.gate_conf, via_user_ssh=via, ticket_key=key)
            await self._push_key(alias, push)
        else:
            await self._inst.install(alias, p.gate_script, p.authorized_line, p.gate_conf, via_user_ssh=via)
        return text

    async def rotate_ticket_key(self, alias: str, *, via: str) -> None:
        """H1: new key -> target (confirmation in the installer) -> TicketKeyRotated. Needs the owner's own ssh access (`via`).
        Target first, local second (A9)."""
        self._check(alias)
        if not self._tickets:
            raise TicketError("ticket minter not configured", alias=alias)

        async def push(key: str) -> None:
            await self._inst.rotate_ticket_key(alias, key, via_user_ssh=via)  # declined/failed => local key unchanged
        await self._push_key(alias, push)

    async def prune_backups(self, alias: str, *, via: str, keep: int = 1, dry_run: bool = False) -> Sequence[str]:
        self._check(alias)
        return await self._inst.prune_backups(alias, keep, via_user_ssh=via, dry_run=dry_run)

    async def uninstall(self, alias: str, *, via: str) -> None:
        self._check(alias)
        await self._inst.uninstall(alias, via_user_ssh=via)

    async def status(self, alias: str, *, via: str) -> Mapping[str, Any]:
        self._check(alias)
        return await self._inst.status(alias, via_user_ssh=via)
