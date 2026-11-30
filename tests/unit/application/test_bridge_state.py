import pytest

from csb import events as ev
from csb.errors import BridgeDisabledError, PanicLockedError, TunnelError
from tests.unit.application.world import make_world


async def test_disable_then_enable_publishes_after_state_written(tmp_path):
    w = make_world(tmp_path)
    seen = []

    async def spy(e):
        seen.append(dict(w.store.read_state()))

    w.inner.subscribe(ev.BridgeDisabled, spy)
    await w.bridge.disable(actor="cli")
    assert seen[0]["enabled"] is False and w.tunnel.ingress is False
    await w.bridge.enable(actor="cli")
    assert w.state.view().enabled and w.tunnel.ingress and w.events(ev.BridgeEnabled)[0].actor == "cli"
    assert {"BridgeEnabled", "BridgeDisabled"} <= set(w.audited())


async def test_ensure_serving_states(tmp_path):
    w = make_world(tmp_path, enabled=False)
    with pytest.raises(BridgeDisabledError):
        w.state.ensure_serving()
    w.store.write_state({"enabled": True, "panic_locked": False, "key_revoked": True})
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
    w.store.write_state({"enabled": False, "panic_locked": True})
    with pytest.raises(PanicLockedError):
        await w.bridge.enable()
    st = await w.bridge.enable(clear_panic=True)
    assert st.enabled and not st.panic_locked


async def test_enable_reverts_state_when_tunnel_fails(tmp_path):
    w = make_world(tmp_path, enabled=False)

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
    assert not w.state.view().enabled and w.events(ev.BridgeDisabled)
