"""In-memory SecretVault honouring the port contract (H14). Real crypto is covered by tests/contract/test_secret_vault.py."""
from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Literal

from csb.adapters.passphrase import check_strength
from csb.errors import BridgeLockedError, CsbError, UnlockFailedError
from csb.events import BridgeLocked, BridgeUnlocked, Event
from tests.fakes.samples import T0

NAME_RE = re.compile(r"^(ssh_key|totp|tunnel_credential|ticket/[A-Za-z0-9._-]{1,64})$")


class FakeSecretVault:
    """`FakeSecretVault(secrets={...}, unlocked=True)` for consumers (TicketMinter, TOTP, tunnel)."""

    def __init__(self, passphrase: str = "correct horse battery 42!", *, secrets: Mapping[str, bytes] | None = None,
                 unlocked: bool = False, plaintext_paths: Mapping[str, str] | None = None,
                 emit: Callable[[Event], None] | None = None) -> None:
        self._pass = passphrase
        self._store: dict[str, bytes] = dict(secrets or {})
        self._open = unlocked
        self._plain = dict(plaintext_paths or {})
        self.events: list[Event] = []
        self._emit = emit
        self.lock_reasons: list[str] = []

    def _pub(self, e: Event) -> None:
        self.events.append(e)
        if self._emit:
            self._emit(e)

    @property
    def unlocked(self) -> bool:
        return self._open

    def exists(self) -> bool:
        return True

    def init(self, passphrase: str) -> None:
        check_strength(passphrase)
        self._pass, self._open = passphrase, True

    def unlock(self, passphrase: str, *, peer_uid: int | None = None) -> None:
        if passphrase != self._pass:
            raise UnlockFailedError("unlock failed")
        self._open = True
        self._pub(BridgeUnlocked(at=T0))

    def lock(self, reason: Literal["off", "idle", "panic", "stop", "cli"]) -> None:
        self.lock_reasons.append(reason)
        if self._open:
            self._open = False
            self._pub(BridgeLocked(at=T0, reason=reason))

    def get(self, name: str) -> bytes:
        if not self._open:
            raise BridgeLockedError("bridge is locked; run `csb on`")
        if name not in self._store:
            raise CsbError(f"secret {name!r} not found")
        return self._store[name]

    def put(self, name: str, secret: bytes) -> None:
        if not self._open:
            raise BridgeLockedError("bridge is locked; run `csb on`")
        if not NAME_RE.match(name):
            raise CsbError(f"invalid secret name {name!r}")
        self._store[name] = secret

    def change_passphrase(self, old: str, new: str) -> None:
        if old != self._pass:
            raise UnlockFailedError("unlock failed")
        check_strength(new)
        self._pass = new

    def migrate_plaintext(self, paths: dict[str, str]) -> list[str]:
        if not self._open:
            raise BridgeLockedError("bridge is locked; run `csb on`")
        done = []
        for n, p in sorted(paths.items()):
            f = Path(p)
            if f.exists():
                self.put(n, f.read_bytes())
                f.unlink()
                done.append(n)
        return done

    def plaintext_leftovers(self) -> list[str]:
        return sorted(n for n, p in self._plain.items() if Path(p).exists())

    def reset(self) -> None:
        self._store.clear()
        self._open = False
