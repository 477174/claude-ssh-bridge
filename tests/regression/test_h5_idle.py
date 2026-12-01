"""H5: idle auto-off survives host suspend (monotonic frozen), status/list never count as activity, loop fires, revokes grants + executor off."""
from __future__ import annotations

import asyncio
from datetime import timedelta

from csb import events as ev
from tests.fakes.ports import FakeClock
from tests.unit.application.world import CALLER, make_cfg, make_world


class SuspendClock(FakeClock):
    """monotonic frozen; wall advances (VM suspended)."""

    def advance_wall(self, seconds: float) -> None:
        self._now += timedelta(seconds=seconds)


async def test_h5_idle_fires_after_suspend_gap(tmp_path):
    w = make_world(tmp_path, cfg=make_cfg(idle_min=120))
    c = w.clock
    c._now += timedelta(minutes=130)  # monotonic untouched
    assert await w.idle.check() is True
    assert not w.state.view().enabled and w.events(ev.BridgeDisabled)[0].actor == "idle"


async def test_h5_negative_wall_jump_ignored(tmp_path):
    w = make_world(tmp_path, cfg=make_cfg(idle_min=2))
    w.clock._now -= timedelta(hours=5)
    assert await w.idle.check() is False
    assert w.idle.elapsed_s() == 0.0


async def test_h5_status_does_not_touch(tmp_path):
    w = make_world(tmp_path)
    w.clock.advance(59)
    await w.facade.status(caller=CALLER)
    await w.facade.list_aliases(caller=CALLER)
    w.clock.advance(2)
    assert await w.idle.check() is True


async def test_h5_idle_turns_executor_off_and_revokes(tmp_path):
    w = make_world(tmp_path)
    w.clock.advance(61)
    assert await w.idle.check() is True
    assert w.ssh.on is False and w.oauth.calls == [("idle", "idle")] and w.events(ev.GrantsRevoked)[0].reason == "idle"


async def test_h5_idle_loop_fires(tmp_path):
    w = make_world(tmp_path)
    w.idle._interval = 0.01
    w.clock.advance(61)  # FakeClock.sleep advances virtual time instantly
    t = asyncio.create_task(w.idle.run())
    for _ in range(50):
        await asyncio.sleep(0)
        if w.events(ev.BridgeDisabled):
            break
    t.cancel()
    assert len(w.events(ev.BridgeDisabled)) == 1


async def test_h5_status_reports_idle(tmp_path):
    w = make_world(tmp_path)
    w.clock.advance(30)
    assert w.idle.info() == {"elapsed_min": 0.5, "limit_min": 1}
