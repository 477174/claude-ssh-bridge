"""WP-A: TargetAdmin ticket-key lifecycle (h1_*) and prune plumbing (h12_*)."""
from __future__ import annotations

import re

import pytest

from csb.application import TargetAdmin, TargetPayload
from csb.errors import TicketError
from csb.events import TicketKeyRotated
from tests.fakes.ports import FakeClock, FakeEventBus

KEY = "ab" * 32


class Minter:
    def __init__(self) -> None:
        self.rotated: list[tuple[str, str | None]] = []

    def rotate(self, alias: str, key: str | None = None) -> str:
        self.rotated.append((alias, key))
        return key or KEY

    def mint(self, alias, argv, request_hash):  # pragma: no cover
        raise NotImplementedError

    def destroy(self, alias=None):  # pragma: no cover
        raise NotImplementedError


class Inst:
    def __init__(self, has_key: bool) -> None:
        self.has_key, self.installs, self.rotations, self.prunes = has_key, [], [], []

    def plan(self, alias, gs, line, conf, *, via_user_ssh, ticket_key=None):
        assert ticket_key in (None, "0" * 64)  # plan never sees the real key
        return "plan"

    async def install(self, alias, gs, line, conf, *, via_user_ssh, ticket_key=None):
        self.installs.append(ticket_key)

    async def status(self, alias, *, via_user_ssh):
        return {"installed": True, "ticket_key": self.has_key}

    async def rotate_ticket_key(self, alias, ticket_key, *, via_user_ssh):
        self.rotations.append((alias, ticket_key))

    async def prune_backups(self, alias, keep, *, via_user_ssh, dry_run=False):
        self.prunes.append((alias, keep, dry_run))
        return ["/p"]


def mk(has_key: bool, minter=True):
    inst, bus = Inst(has_key), FakeEventBus()
    m = Minter()
    t = TargetAdmin(installer=inst, aliases=lambda: {"web-1"}, payload=lambda a: TargetPayload("g", "l", "c"),
                    minter=m if minter else None, bus=bus, clock=FakeClock())
    return t, inst, m, bus


async def test_h1_first_install_generates_and_pushes_key():
    t, inst, m, bus = mk(has_key=False)
    await t.install("web-1", via="adm")
    assert re.fullmatch("[0-9a-f]{64}", inst.installs[0]) and m.rotated == [("web-1", inst.installs[0])]  # A9: target first, local second
    assert [type(e) for e in bus.published] == [TicketKeyRotated] and KEY not in repr(bus.published)


async def test_h1_reinstall_keeps_existing_key_unless_new_key():
    t, inst, m, _ = mk(has_key=True)
    await t.install("web-1", via="adm")
    assert inst.installs == [None] and m.rotated == []
    await t.install("web-1", via="adm", new_key=True)
    assert re.fullmatch("[0-9a-f]{64}", inst.installs[-1]) and m.rotated == [("web-1", inst.installs[-1])]


async def test_h1_rotate_ticket_key_publishes():
    t, inst, m, bus = mk(has_key=True)
    await t.rotate_ticket_key("web-1", via="adm")
    assert re.fullmatch("[0-9a-f]{64}", inst.rotations[0][1]) and m.rotated == [("web-1", inst.rotations[0][1])]
    assert bus.published[0].action == "rotated"
    with pytest.raises(TicketError):
        await mk(True, minter=False)[0].rotate_ticket_key("web-1", via="adm")


async def test_h12_prune_passthrough():
    t, inst, *_ = mk(True)
    assert await t.prune_backups("web-1", via="adm", keep=2, dry_run=True) == ["/p"] and inst.prunes == [("web-1", 2, True)]
