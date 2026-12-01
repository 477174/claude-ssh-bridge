import pytest

from csb import events as ev
from csb.errors import BridgeDisabledError, ExecutorUnavailableError, PanicLockedError, TunnelError
from tests.unit.application.world import FakeOAuth, make_cfg, make_world


async def test_disable_then_enable_publishes_after_state_written(tmp_path):
    w = make_world(tmp_path)
    seen = []

    async def spy(e):
        seen.append(dict(w.store.read_state()))

    w.inner.subscribe(ev.BridgeDisabled, spy)
    await w.bridge.disable(actor="cli")
    assert seen[0]["enabled"] is False and w.tunnel.ingress is False
    w.ssh.on = True  # the owner/root CLI switches the executor ON first
    await w.bridge.enable(actor="cli")
    assert w.state.view().enabled and w.tunnel.ingress and w.events(ev.BridgeEnabled)[0].actor == "cli"
    assert {"BridgeEnabled", "BridgeDisabled"} <= set(w.audited())


async def test_enable_refuses_while_executor_is_off_and_never_turns_it_on(tmp_path):
    w = make_world(tmp_path, enabled=False, executor_on=False)
    with pytest.raises(BridgeDisabledError, match="executor is OFF"):
        await w.bridge.enable()
    assert not w.state.view().enabled and w.ssh.on is False and w.ssh.set_on_calls == [] and not w.events(ev.BridgeEnabled)


async def test_enable_fails_closed_when_executor_unreachable(tmp_path):
    w = make_world(tmp_path, enabled=False)
    w.ssh.down = True
    with pytest.raises(ExecutorUnavailableError):
        await w.bridge.enable()
    assert not w.state.view().enabled


async def test_off_order_executor_off_tunnel_down_grants_revoked_events(tmp_path):
    w = make_world(tmp_path)
    await w.bridge.disable(actor="cli")
    assert w.ssh.on is False and w.ssh.set_on_calls == [(False, "off")] and w.tunnel.ingress is False
    assert w.oauth.calls == [("off", "cli")]
    g = w.events(ev.GrantsRevoked)
    assert len(g) == 1 and g[0].reason == "off" and g[0].count == 3 and w.events(ev.BridgeDisabled)
    assert "GrantsRevoked" in w.audited()


async def test_off_keeps_grants_when_revoke_on_off_false(tmp_path):
    w = make_world(tmp_path, cfg=make_cfg(revoke_on_off=False))
    await w.bridge.disable()
    assert w.oauth.calls == [] and not w.events(ev.GrantsRevoked) and w.ssh.on is False


async def test_off_revoke_failure_still_disables_everything_then_raises(tmp_path):
    w = make_world(tmp_path, oauth=FakeOAuth(fail=True))
    with pytest.raises(Exception, match="revoke grants"):
        await w.bridge.disable()
    assert not w.state.view().enabled and w.ssh.on is False and w.tunnel.ingress is False and w.events(ev.BridgeDisabled)


async def test_off_with_executor_down_does_not_fail_the_off(tmp_path):
    w = make_world(tmp_path)
    w.ssh.down = True
    await w.bridge.disable()
    assert not w.state.view().enabled and w.oauth.calls


async def test_ensure_serving_states(tmp_path):
    w = make_world(tmp_path, enabled=False)
    with pytest.raises(BridgeDisabledError):
        w.state.ensure_serving()
    w.store.write_state({"enabled": True, "panic_locked": True})
    with pytest.raises(PanicLockedError):
        w.state.ensure_serving()


async def test_unreadable_state_is_disabled_and_locked(tmp_path):
    w = make_world(tmp_path)
    w.store.write_state({"unreadable": True})
    v = w.state.view()
    assert not v.enabled and v.panic_locked
    with pytest.raises(PanicLockedError):
        w.state.ensure_serving()


async def test_enable_blocked_while_panic_locked_unless_cleared(tmp_path):
    w = make_world(tmp_path, enabled=False)
    w.ssh.on = True
    w.store.write_state({"enabled": False, "panic_locked": True})
    with pytest.raises(PanicLockedError):
        await w.bridge.enable()
    st = await w.bridge.enable(clear_panic=True)
    assert st.enabled and not st.panic_locked


async def test_enable_refused_after_panic_destroyed_the_tunnel_credential(tmp_path):
    w = make_world(tmp_path, enabled=False)
    w.ssh.on = True
    w.store.write_state({"enabled": False, "panic_locked": False, "tunnel_credential_destroyed": True})
    with pytest.raises(PanicLockedError, match="rotate-credential"):
        await w.bridge.enable()


async def test_enable_reverts_state_when_tunnel_fails(tmp_path):
    w = make_world(tmp_path, enabled=False)
    w.ssh.on = True

    async def boom(_):
        raise TunnelError("x")

    w.tunnel.enable_ingress = boom
    with pytest.raises(TunnelError):
        await w.bridge.enable()
    assert not w.state.view().enabled and not w.events(ev.BridgeEnabled)


async def test_disable_still_persists_and_publishes_when_tunnel_fails(tmp_path):
    w = make_world(tmp_path)

    async def boom(_):
        raise TunnelError("x")

    w.tunnel.disable_ingress = boom
    with pytest.raises(TunnelError):
        await w.bridge.disable()
    assert not w.state.view().enabled and w.events(ev.BridgeDisabled) and w.ssh.on is False
