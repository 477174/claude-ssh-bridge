import asyncio

import pytest

from csb import application as app
from csb import events as ev
from csb.errors import ConfigDriftError
from tests.unit.application.world import make_world


def make_serve(w, drift=()):
    calls = []
    detect = list(drift)
    d = app.CheckDrift(detect=lambda: detect, clock=w.clock, bus=w.bus)

    async def start():
        calls.append("tunnel_start")

    async def stop():
        calls.append("tunnel_stop")

    async def off():
        calls.append("ingress_off")

    s = app.Serve(cfg=w.cfg, state=w.state, set_state=w.bridge, drift=d, idle=w.idle,
                  start_tunnel=start, stop_tunnel=stop, disable_ingress=off)
    return s, calls


async def run(s, w, **kw):
    async def server():
        await asyncio.sleep(0)

    await s.run(server, lambda: None, **kw)


async def test_refuses_to_serve_on_drift_and_publishes(tmp_path):
    w = make_world(tmp_path)
    s, calls = make_serve(w, drift=["/x/ssh/config"])
    with pytest.raises(ConfigDriftError):
        await run(s, w)
    assert calls == [] and w.events(ev.ConfigDriftDetected)[0].artefact == "/x/ssh/config"


async def test_start_enabled_enables_unless_panic_locked(tmp_path):
    w = make_world(tmp_path, enabled=False)
    w.ssh.on = True  # the owner already ran `csb on`
    s, calls = make_serve(w)
    await run(s, w, start_enabled=True)
    assert w.state.view().enabled and calls == ["tunnel_start", "tunnel_stop"]
    w2 = make_world(tmp_path, enabled=False)
    w2.store.write_state({"enabled": False, "panic_locked": True})
    s2, _ = make_serve(w2)
    await run(s2, w2, start_enabled=True)
    assert not w2.state.view().enabled and w2.state.view().panic_locked


async def test_not_start_enabled_keeps_disabled_and_cuts_ingress(tmp_path):
    w = make_world(tmp_path, enabled=False)
    s, calls = make_serve(w)
    await run(s, w)
    assert not w.state.view().enabled and "ingress_off" in calls


async def test_start_enabled_with_executor_off_stays_off_and_cuts_ingress(tmp_path):
    w = make_world(tmp_path, enabled=False, executor_on=False)
    s, calls = make_serve(w)
    await run(s, w, start_enabled=True)  # the daemon cannot turn the executor ON: boot continues OFF
    assert not w.state.view().enabled and "ingress_off" in calls and w.ssh.set_on_calls == []


async def test_start_enabled_with_executor_down_stays_off(tmp_path):
    w = make_world(tmp_path, enabled=False)
    w.ssh.down = True
    s, calls = make_serve(w)
    await run(s, w, start_enabled=True)
    assert not w.state.view().enabled and "ingress_off" in calls


async def test_idle_loop_runs_and_stops_with_server(tmp_path):
    w = make_world(tmp_path)
    s, _ = make_serve(w)
    w.clock.advance(61)

    async def server():
        for _ in range(20):
            await asyncio.sleep(0)

    await s.run(server, lambda: None)
    assert not w.state.view().enabled  # the idle loop disabled it (FakeClock.sleep is instant)
