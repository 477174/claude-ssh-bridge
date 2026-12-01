"""T14/S17: panic blocks use even if the server was already running or an approval was already granted."""
import asyncio

import pytest

from csb.errors import PanicLockedError
from tests.unit.application.world import CALLER, make_cfg, make_world


async def test_t14_panic_blocks_even_if_started(tmp_path):
    w = make_world(tmp_path)
    await w.panic.trigger()
    w.store.write_state({**w.store.read_state(), "enabled": True})  # tampered/stale "enabled" while locked
    with pytest.raises(PanicLockedError):
        await w.execute.execute(tool="ssh_read", alias="web-1", argv=("ls",), reason=None, caller=CALLER)
    with pytest.raises(PanicLockedError):
        await w.bridge.enable()
    assert w.ssh.calls == [] and w.ssh.on is False and w.unit_stops == [1]


async def test_t14_granted_approval_is_not_executed_after_panic(tmp_path):
    w = make_world(tmp_path, cfg=make_cfg(mode="all"), wait_s=0.05)
    r = await w.execute.execute(tool="ssh_exec", alias="web-1", argv=("echo", "x"), reason=None, caller=CALLER)
    await w.channel.decide(r["approval_id"], "granted")
    for _ in range(20):
        await asyncio.sleep(0)
    await w.panic.trigger()
    with pytest.raises(PanicLockedError):
        await w.execute.poll(approval_id=r["approval_id"], caller=CALLER)
    assert w.ssh.calls == []


async def test_t14_restart_stays_locked_until_cleared(tmp_path):
    w = make_world(tmp_path)
    await w.panic.trigger()
    w2 = make_world(tmp_path, enabled=False)  # "restart": state is re-read from the store only
    w2.store.write_state(dict(w.store.read_state()))
    w2.ssh.on = True  # the owner turned the executor back on
    assert w2.state.view().panic_locked
    assert (await w2.bridge.enable(clear_panic=True)).panic_locked is False
