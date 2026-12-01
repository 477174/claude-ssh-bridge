import pytest

from csb import events as ev
from csb.errors import PanicLockedError, TunnelError
from tests.unit.application.world import CALLER, make_world


async def test_panic_persists_locks_cuts_everything_and_publishes(tmp_path):
    w = make_world(tmp_path)
    rep = await w.panic.trigger()
    s = w.store.read_state()
    assert s["enabled"] is False and s["panic_locked"]
    assert rep.executor_off and rep.ingress_disabled and rep.grants_revoked == 3 and w.tunnel.ingress is False and w.tunnel.running is False
    assert w.ssh.on is False and w.ssh.set_on_calls == [(False, "panic")] and w.unit_stops == [1]
    assert w.oauth.calls == [("panic", "cli")]
    assert [(g.reason, g.count) for g in w.events(ev.GrantsRevoked)] == [("panic", 3)]
    assert w.events(ev.PanicTriggered) and "PanicTriggered" in w.audited() and "GrantsRevoked" in w.audited()
    assert any("--clear-panic" in x for x in rep.revocation_steps) and not any("key rotate" in x for x in rep.revocation_steps)


async def test_panic_survives_partial_failures(tmp_path):
    w = make_world(tmp_path)

    async def boom(_):
        raise TunnelError("down")

    async def bad_units():
        raise OSError("not root")

    w.tunnel.disable_ingress = boom
    w.panic._stop_units = bad_units
    rep = await w.panic.trigger()
    assert not rep.ingress_disabled and len(rep.warnings) == 2 and rep.executor_off
    assert w.store.read_state()["panic_locked"] and w.events(ev.PanicTriggered)


async def test_panic_with_unreachable_executor_is_not_a_warning(tmp_path):
    w = make_world(tmp_path)
    w.ssh.down = True
    rep = await w.panic.trigger()
    assert rep.executor_off and not rep.warnings and w.store.read_state()["panic_locked"]


async def test_panic_executor_refusing_set_off_is_reported(tmp_path):
    w = make_world(tmp_path)

    async def deny(on, *, reason):
        raise PanicLockedError("nope")
    w.ssh.set_on = deny
    rep = await w.panic.trigger()
    assert not rep.executor_off and any("executor not switched off" in x for x in rep.warnings)


async def test_panic_blocks_execute_and_enable(tmp_path):
    w = make_world(tmp_path)
    await w.panic.trigger()
    with pytest.raises(PanicLockedError):
        await w.execute.execute(tool="ssh_exec", alias="web-1", argv=("echo", "x"), reason=None, caller=CALLER)
    w.ssh.on = True
    with pytest.raises(PanicLockedError):
        await w.bridge.enable()


async def test_panic_destroys_tunnel_credential_unless_kept(tmp_path):
    w = make_world(tmp_path)
    gone = []
    w.panic._destroy_cred = lambda: gone.append(1)
    rep = await w.panic.trigger()
    assert gone == [1] and rep.tunnel_credential_destroyed and w.store.read_state()["tunnel_credential_destroyed"]
    rep2 = await make_world(tmp_path / "k").panic.trigger(keep_tunnel_credential=True)
    assert rep2.tunnel_credential_destroyed is False
