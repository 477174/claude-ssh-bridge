"""H14 unlock/lock orchestration + global rate limit. Passphrase is never logged or put in events."""
from __future__ import annotations

import asyncio
from collections.abc import Callable, Sequence
from datetime import timedelta

from csb.config.schema import VaultCfg
from csb.errors import CsbError, UnlockFailedError
from csb.events import UnlockFailed
from csb.ports import Clock, EventBus, SecretVault, SshAgent

LOCKOUT_CAP_S = 3600


class UnlockService:
    """BridgeUnlocked/BridgeLocked are published by the SecretVault (via its emit hook); UnlockFailed here."""

    def __init__(self, vault: SecretVault, agent: SshAgent, bus: EventBus, clock: Clock, cfg: VaultCfg, *,
                 idle_minutes: int, lock_hooks: Sequence[Callable[[], None]] = ()) -> None:
        self._vault, self._agent, self._bus, self._clock, self._cfg = vault, agent, bus, clock, cfg
        self._idle_s = idle_minutes * 60
        self._hooks = tuple(lock_hooks)  # e.g. delete tmpfs tunnel credential
        self._fails = 0
        self._streak = 0  # lockout count (exponent)
        self._until = 0.0  # monotonic

    @property
    def unlocked(self) -> bool:
        return self._vault.unlocked

    def retry_after_s(self) -> int:
        return max(0, int(self._until - self._clock.monotonic() + 0.999))

    async def unlock(self, passphrase: str, *, peer_uid: int | None = None) -> str | None:
        """Returns the agent socket path (None when no ssh_key stored yet)."""
        wait = self.retry_after_s()
        if wait:
            await self._failed(peer_uid)
            raise UnlockFailedError("unlock failed", retry_after_s=wait)
        try:
            await asyncio.to_thread(self._vault.unlock, passphrase, peer_uid=peer_uid)
        except UnlockFailedError:
            self._fails += 1
            if self._fails >= self._cfg.unlock_max_failures:
                self._until = self._clock.monotonic() + min(self._cfg.unlock_lockout_s * 2 ** self._streak, LOCKOUT_CAP_S)
                self._streak += 1
                self._fails = 0
            await self._failed(peer_uid)
            raise UnlockFailedError("unlock failed", retry_after_s=self.retry_after_s()) from None
        self._fails = self._streak = 0
        try:
            return self._agent.start(self._vault.get("ssh_key"), self._idle_s)
        except CsbError as e:
            if "not found" in str(e):
                return None  # vault without an ssh key yet
            self.lock("cli")
            raise

    async def _failed(self, peer_uid: int | None) -> None:
        wait = self.retry_after_s()
        until = self._clock.now() + timedelta(seconds=wait) if wait else None
        await self._bus.publish(UnlockFailed(at=self._clock.now(), attempt=self._fails or self._cfg.unlock_max_failures,
                                             locked_until=until, peer_uid=peer_uid))

    def lock(self, reason: str) -> None:
        """off/idle/panic/stop/cli: agent killed, tmpfs credential deleted, vault wiped (publishes BridgeLocked). Idempotent."""
        self._agent.stop()
        for h in self._hooks:
            h()
        self._vault.lock(reason)  # type: ignore[arg-type]

    def recover(self) -> None:
        """Service start after crash/boot: remove stale agent + credential; stay LOCKED."""
        self._agent.stop()
        for h in self._hooks:
            h()
