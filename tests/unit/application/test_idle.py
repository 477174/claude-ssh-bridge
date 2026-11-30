from csb import events as ev
from tests.unit.application.world import CALLER, make_cfg, make_world

MIN = 60.0


async def test_idle_expiry_disables_with_actor_idle(tmp_path):
    w = make_world(tmp_path)
    w.clock.advance(MIN - 1)
    assert await w.idle.check() is False
    w.clock.advance(2)
    assert await w.idle.check() is True
    assert not w.state.view().enabled and w.events(ev.BridgeDisabled)[0].actor == "idle" and w.tunnel.ingress is False


async def test_activity_resets_window(tmp_path):
    w = make_world(tmp_path)
    w.clock.advance(MIN - 1)
    await w.facade.status(caller=CALLER)  # any facade call is activity
    w.clock.advance(MIN - 1)
    assert await w.idle.check() is False


async def test_pending_approval_counts_as_activity(tmp_path):
    w = make_world(tmp_path, wait_s=0.01)
    await w.execute.execute(tool="ssh_exec", alias="web-1", argv=("echo", "x"), reason=None, caller=CALLER)
    w.clock.advance(10 * MIN)
    assert await w.idle.check() is False


async def test_enable_event_restarts_window(tmp_path):
    w = make_world(tmp_path, enabled=False)
    w.clock.advance(10 * MIN)
    await w.bridge.enable()
    w.clock.advance(MIN - 1)
    assert await w.idle.check() is False


async def test_zero_minutes_disables_feature_and_disabled_bridge_is_noop(tmp_path):
    w = make_world(tmp_path, cfg=make_cfg(idle_min=0))
    w.clock.advance(10_000)
    assert await w.idle.check() is False
    w2 = make_world(tmp_path, enabled=False)
    w2.clock.advance(10_000)
    assert await w2.idle.check() is False
