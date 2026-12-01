from __future__ import annotations

import pytest

from csb.application.setup import SetupRunner, toposort
from csb.errors import ConfigError, SetupBlockedError
from csb.events import SetupStepCompleted, SetupStepFailed
from csb.ports import StepState
from tests.fakes.ports import FakeClock, FakeEventBus
from tests.fakes.setup import FakeSetupPrompter, mutations
from tests.unit.setup.conftest import Rig


class S:
    def __init__(self, id, needs=(), state="pending", fail=None, log=None):
        self.id, self.title, self.needs, self.state, self.fail, self.log = id, id, tuple(needs), state, fail, log if log is not None else []
        self.done = state == "done"

    async def detect(self, ctx): return StepState("done" if self.done else self.state, fix_hint="hint" if self.state == "blocked" else None)
    async def run(self, ctx):
        self.log.append(self.id)
        if self.fail: raise self.fail
        self.done = True
    async def verify(self, ctx): return StepState("done" if self.done else "pending")


def mk(steps):
    bus = FakeEventBus()
    return SetupRunner(steps, FakeSetupPrompter(), bus, FakeClock()), bus


def test_toposort_orders_by_needs_and_rejects_cycles():
    a, b, c = S("a"), S("b", ["a"]), S("c", ["b"])
    assert [s.id for s in toposort([c, b, a])] == ["a", "b", "c"]
    with pytest.raises(ConfigError):
        toposort([S("a", ["b"]), S("b", ["a"])])
    with pytest.raises(ConfigError):
        toposort([S("a", ["zz"])])


async def test_run_in_order_then_second_run_is_noop():
    log = []
    r, _bus = mk([S("c", ["b"], log=log), S("b", ["a"], log=log), S("a", log=log)])
    ctx = Rig().ctx()
    res = await r.run(ctx)
    assert log == ["a", "b", "c"] and [x.changed for x in res] == [True] * 3
    res2 = await r.run(ctx)
    assert [x.changed for x in res2] == [False] * 3 and log == ["a", "b", "c"]


async def test_blocked_stops_and_raises_with_details():
    log = []
    r, bus = mk([S("a", state="blocked", log=log), S("b", ["a"], log=log)])
    with pytest.raises(SetupBlockedError) as e:
        await r.run(Rig().ctx())
    assert e.value.details == {"step": "a", "fix_hint": "hint"} and log == []
    assert any(isinstance(x, SetupStepFailed) and x.step == "a" for x in bus.published)


async def test_blocked_propagates_in_plan():
    r, _ = mk([S("a", state="blocked"), S("b", ["a"])])
    plan = await r.plan(Rig().ctx())
    assert [(s.id, st.status) for s, st in plan] == [("a", "blocked"), ("b", "blocked")]


async def test_failure_stops_later_steps_and_publishes_failed():
    log = []
    r, bus = mk([S("a", fail=ConfigError("boom"), log=log), S("b", ["a"], log=log)])
    with pytest.raises(ConfigError):
        await r.run(Rig().ctx())
    assert log == ["a"]
    f = [x for x in bus.published if isinstance(x, SetupStepFailed)]
    assert f and f[0].code == "config_invalid"


async def test_verify_failure_is_a_step_failure():
    s = S("a"); s.verify = lambda ctx: _pending()
    r, _bus = mk([s])
    with pytest.raises(SetupBlockedError):
        await r.run(Rig().ctx())


async def _pending():
    return StepState("pending", "nope")


async def test_reconfigure_forces_step_and_rechecks_dependents():
    log = []
    a, b = S("a", state="done", log=log), S("b", ["a"], state="done", log=log)
    r, _ = mk([a, b])
    res = await r.run(Rig().ctx(reconfigure=("a",)))
    assert log == ["a"] and [x.changed for x in res] == [True, False]


async def test_reconfigure_unknown_step_rejected():
    r, _ = mk([S("a")])
    with pytest.raises(ConfigError):
        await r.run(Rig().ctx(reconfigure=("nope",)))


async def test_check_is_read_only_and_exit_semantics():
    rig = Rig()
    plan, ok = await rig.runner.check(rig.ctx(check_only=True))
    assert not ok and mutations(rig.w) == [] and rig.bus.published == []
    assert len(plan) == 13 and [s.id for s, _ in plan][:3] == ["legacy", "preflight", "service_user"]


async def test_events_buffered_until_config_then_flushed_in_order():
    rig = Rig()
    await rig.runner.run(rig.ctx())
    ev = [e for e in rig.bus.published if isinstance(e, SetupStepCompleted)]
    assert [e.step for e in ev][:3] == ["legacy", "preflight", "service_user"]
    assert len(ev) == 13 and all(e.changed or e.step for e in ev)


async def test_events_flushed_when_stopped_before_config():
    rig = Rig(world=None)
    rig.w.root = False
    with pytest.raises(SetupBlockedError):
        await rig.runner.run(rig.ctx())
    assert any(isinstance(e, SetupStepFailed) and e.step == "preflight" for e in rig.bus.published)


async def test_full_run_then_idempotent_and_check_ok():
    rig = Rig()
    res = await rig.runner.run(rig.ctx())
    # already satisfied by the world: nothing to do (no legacy install, cloudflared current, nothing changes for these)
    assert {x.step.id for x in res if not x.changed} == {"legacy", "preflight", "cloudflared"}
    rig.w.calls.clear()
    rig.bus.published.clear()
    rig.w.grants = True  # a client is authorized
    res2 = await rig.runner.run(rig.ctx())
    assert {x.step.id for x in res2 if x.changed} == {"doctor"}  # the alias probes re-run every time (read-only on the host)
    assert mutations(rig.w) == []
    plan, ok = await rig.runner.check(rig.ctx(check_only=True))
    assert ok, [(s.id, st) for s, st in plan if st.status != "done"]


async def test_resume_after_stop_at_each_boundary():
    for stop in ("install", "config", "units", "totp"):
        rig = Rig()
        rig.w.fail = {}
        # run all but make `stop` explode once, then resume on the same world
        step = rig.step(stop); orig = step.run
        async def boom(ctx, _o=orig):
            raise ConfigError("kill")
        step.run = boom
        with pytest.raises(ConfigError):
            await rig.runner.run(rig.ctx())
        step.run = orig
        rig.w.calls.clear()
        await rig.runner.run(rig.ctx())
        assert (await rig.runner.plan(rig.ctx()))[0][1].status == "done"
        assert all(c[0] != "ensure_service_user" for c in rig.w.calls)
