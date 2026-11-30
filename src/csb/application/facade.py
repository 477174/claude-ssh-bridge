"""ToolFacade implementation consumed by the MCP server adapter."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, Literal

from csb.config.schema import Config
from csb.ports import AccessClaims

from .bridge_state import BridgeStateService
from .execute_command import ExecuteCommand
from .idle import IdleMonitor
from .status import Status


class BridgeFacade:
    def __init__(self, *, cfg: Config, execute: ExecuteCommand, state: BridgeStateService, status: Status,
                 idle: IdleMonitor) -> None:
        self._cfg, self._exec, self._state, self._status, self._idle = cfg, execute, state, status, idle

    async def execute(self, *, tool: Literal["ssh_read", "ssh_exec"], alias: str, argv: tuple[str, ...],
                      reason: str | None, caller: AccessClaims) -> Mapping[str, Any]:
        return await self._exec.execute(tool=tool, alias=alias, argv=argv, reason=reason, caller=caller)

    async def poll(self, *, approval_id: str, caller: AccessClaims) -> Mapping[str, Any]:
        self._state.ensure_serving()
        return await self._exec.poll(approval_id=approval_id, caller=caller)

    async def list_aliases(self, *, caller: AccessClaims) -> Sequence[Mapping[str, Any]]:
        self._state.ensure_serving()
        self._idle.touch()
        return [{"alias": n, "host": a.host,
                 "read_patterns": [*self._cfg.policy.read_allowlist, *a.read_patterns],
                 "read_without_approval": a.read_without_approval}
                for n, a in sorted(self._cfg.aliases.items())]

    async def status(self, *, caller: AccessClaims) -> Mapping[str, Any]:
        self._idle.touch()
        return self._status.brief()
