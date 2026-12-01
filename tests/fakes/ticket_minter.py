"""Fake TicketMinter (records calls; scriptable failure)."""
from __future__ import annotations

from csb.errors import TicketError


class FakeTicketMinter:
    def __init__(self, fail: Exception | None = None) -> None:
        self.fail, self.minted, self.rotated, self.destroyed = fail, [], [], []

    def mint(self, alias: str, argv: tuple[str, ...], request_hash: str) -> str:
        if self.fail:
            raise self.fail
        if not argv:
            raise TicketError("empty argv")
        n = len(self.minted)
        self.minted.append((alias, argv, request_hash))
        return f"1000000-1000060-{n:032x}-{request_hash}-{'0' * 64}"

    def rotate(self, alias: str, key: str | None = None) -> str:
        self.rotated.append(alias)
        return key or "11" * 32

    def destroy(self, alias: str | None = None) -> None:
        self.destroyed.append(alias)
