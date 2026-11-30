"""Target admin: install/uninstall/status/plan of csb-gate + gate.conf + authorized_keys on a target."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from csb.errors import AliasNotAllowedError
from csb.ports import TargetInstaller


@dataclass(frozen=True, slots=True)
class TargetPayload:
    gate_script: str
    authorized_line: str
    gate_conf: str


class TargetAdmin:
    """`payload(alias)` renders the artefacts (composition: generators.gate/authorized_keys). Confirmation lives in the
    installer's constructor callback (UserAbortError unless True)."""

    def __init__(self, *, installer: TargetInstaller, aliases: Callable[[], set[str]],
                 payload: Callable[[str], TargetPayload]) -> None:
        self._inst, self._aliases, self._payload = installer, aliases, payload

    def _check(self, alias: str) -> None:
        if alias not in self._aliases():
            raise AliasNotAllowedError(f"alias {alias!r} is not configured", alias=alias)

    def plan(self, alias: str, *, via: str) -> str:
        self._check(alias)
        p = self._payload(alias)
        return self._inst.plan(alias, p.gate_script, p.authorized_line, p.gate_conf, via_user_ssh=via)

    async def install(self, alias: str, *, via: str, dry_run: bool = False) -> str:
        """dry_run => returns the plan text, no ssh. Otherwise installs and returns the plan that was confirmed."""
        text = self.plan(alias, via=via)
        if dry_run:
            return text
        p = self._payload(alias)
        await self._inst.install(alias, p.gate_script, p.authorized_line, p.gate_conf, via_user_ssh=via)
        return text

    async def uninstall(self, alias: str, *, via: str) -> None:
        self._check(alias)
        await self._inst.uninstall(alias, via_user_ssh=via)

    async def status(self, alias: str, *, via: str) -> Mapping[str, Any]:
        self._check(alias)
        return await self._inst.status(alias, via_user_ssh=via)
