import pytest

from csb import events as ev
from csb.errors import PanicLockedError, TunnelError
from tests.unit.application.world import CALLER, make_world


async def test_panic_persists_locks_revokes_and_publishes(tmp_path):
    w = make_world(tmp_path)
    rep = await w.panic.trigger()
    s = w.store.read_state()
    assert s["enabled"] is False and s["panic_locked"] and s["key_revoked"]
    assert rep.key_revoked and rep.ingress_disabled and w.revoked == [1] and w.tunnel.ingress is False
    assert any("csb target uninstall web-1" in x for x in rep.revocation_steps)
    assert w.events(ev.PanicTriggered) and "PanicTriggered" in w.audited()
    assert any(n.priority == "high" and "PANIC" in n.title for n in w.notifier.sent)


async def test_panic_survives_partial_failures(tmp_path):
    w = make_world(tmp_path)

    async def boom(_):
        raise TunnelError("down")

    def bad():
        raise OSError("ro fs")

    w.tunnel.disable_ingress = boom
    w.panic._revoke = bad
    rep = await w.panic.trigger()
    assert not rep.ingress_disabled and not rep.key_revoked and len(rep.warnings) == 2
    assert w.store.read_state()["panic_locked"] and w.events(ev.PanicTriggered)


async def test_panic_cancels_pending_approvals_and_blocks_calls(tmp_path):
    w = make_world(tmp_path, wait_s=0.01)
    r = await w.execute.execute(tool="ssh_exec", alias="web-1", argv=("echo", "x"), reason=None, caller=CALLER)
    assert w.book.pending_count() == 1
    await w.panic.trigger()
    assert w.book.pending_count() == 0 and r["status"] == "pending"
    with pytest.raises(PanicLockedError):
        await w.facade.list_aliases(caller=CALLER)
