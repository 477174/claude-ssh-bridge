from csb import events as ev
from tests.unit.application.world import CALLER, make_cfg, make_world

MIN = 60.0


async def test_idle_expiry_disables_revokes_and_reports_reason_idle(tmp_path):
    w = make_world(tmp_path)
    w.clock.advance(MIN - 1)
    assert await w.idle.check() is False
    w.clock.advance(2)
    assert await w.idle.check() is True
    assert not w.state.view().enabled and w.events(ev.BridgeDisabled)[0].actor == "idle" and w.tunnel.ingress is False
    assert w.ssh.on is False and w.ssh.set_on_calls == [(False, "idle")]
    assert w.oauth.calls == [("idle", "idle")]
    g = w.events(ev.GrantsRevoked)
    assert [(x.reason, x.count) for x in g] == [("idle", 3)]


async def test_idle_does_not_revoke_when_revoke_on_off_false(tmp_path):
    w = make_world(tmp_path, cfg=make_cfg(revoke_on_off=False))
    w.clock.advance(2 * MIN)
    assert await w.idle.check() is True and w.oauth.calls == [] and w.ssh.on is False


async def test_activity_resets_window(tmp_path):
    w = make_world(tmp_path)
    w.clock.advance(MIN - 1)
    w.idle.touch()  # execute/poll call this
    w.clock.advance(MIN - 1)
    assert await w.idle.check() is False


async def test_executed_command_touches_idle(tmp_path):
    w = make_world(tmp_path)
    w.clock.advance(MIN - 1)
    await w.execute.execute(tool="ssh_exec", alias="web-1", argv=("echo", "x"), reason=None, caller=CALLER)
    w.clock.advance(MIN - 1)
    assert await w.idle.check() is False


async def test_pending_approval_counts_as_activity(tmp_path):
    w = make_world(tmp_path, cfg=make_cfg(mode="all"), wait_s=0.01)
    await w.execute.execute(tool="ssh_exec", alias="web-1", argv=("echo", "x"), reason=None, caller=CALLER)
    w.clock.advance(10 * MIN)
    assert await w.idle.check() is False


async def test_enable_event_restarts_window(tmp_path):
    w = make_world(tmp_path, enabled=False)
    w.ssh.on = True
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
