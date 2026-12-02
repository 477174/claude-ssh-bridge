"""`csb setup --check` and the doctor alias probe never toggle the bridge, revoke grants or emit state-changing events."""
from tests.fakes.setup import mutations
from tests.unit.setup.conftest import Rig


async def test_check_on_a_live_bridge_changes_nothing():
    rig = Rig()
    rig.w.executor_on, rig.w.bridge, rig.w.grants = True, True, True
    await rig.runner.check(rig.ctx(check_only=True))
    assert mutations(rig.w) == [] and rig.w.executor_on is True and rig.w.bridge is True and rig.w.grants is True
    assert not [c for c in rig.w.calls if c[0] in ("set_bridge", "alias_test")]


async def test_doctor_alias_probe_on_a_live_bridge_leaves_grants_and_state_intact():
    rig = Rig()
    rig.w.executor_on, rig.w.bridge, rig.w.grants = True, True, True
    await rig.step("doctor").run(rig.ctx({"aliases": ("web",)}))
    assert rig.w.executor_on is True and rig.w.bridge is True and rig.w.grants is True
    assert not [c for c in rig.w.calls if c[0] == "set_bridge"]
