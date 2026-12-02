"""Reboot => OFF: ON is bound to the boot id (executor + daemon). Probe while OFF is owner/root only and changes nothing."""
import json

import pytest_asyncio

from csb import events as ev
from tests.unit.application.world import make_world
from tests.unit.executor.harness import OWNER, SVC, Env


@pytest_asyncio.fixture
async def env(tmp_path):
    e = await Env(tmp_path).start()
    yield e
    await e.stop()


async def test_executor_on_does_not_survive_a_reboot(env):
    await env.call({"v": 1, "op": "set_on", "on": True, "reason": "t"}, peer=OWNER)
    assert (await env.call({"v": 1, "op": "status"}))["on"] is True
    env.boot = "boot-B"
    assert (await env.call({"v": 1, "op": "status"}))["on"] is False
    assert (await env.call(env.exec_req()))["code"] == "bridge_disabled"


async def test_executor_start_persists_off_after_reboot(env):
    env.turn_on()
    env.boot = "boot-B"
    assert env.ex.reset_on_new_boot() is True
    assert json.loads(env.state.read_text())["on"] is False
    assert any(x["type"] == "executor.boot_reset" for x in env.audit_lines())
    env.boot = "boot-A"  # same-boot ON is kept
    env.turn_on()
    assert env.ex.reset_on_new_boot() is False and env.ex.read_state()[0] is True


async def test_legacy_state_without_boot_id_is_off(env):
    env.state.parent.mkdir(parents=True)
    env.state.write_text('{"on":true}')
    env.state.chmod(0o600)
    assert env.ex.read_state()[0] is False and env.ex.reset_on_new_boot() is True


async def test_probe_while_off_owner_and_root_only_and_state_unchanged(env):
    req = {"v": 1, "op": "probe", "alias": "web"}
    assert (await env.call(req, peer=SVC))["code"] == "bridge_disabled"
    for peer in (OWNER, 0):
        assert (await env.call(req, peer=peer))["ok"] is True
    assert not env.state.exists() and len(env.ssh_calls()) == 2
    # exec while OFF stays refused even for the owner
    assert (await env.call(env.exec_req(), peer=OWNER))["code"] == "bridge_disabled"


async def test_daemon_new_boot_comes_up_off_and_revokes(tmp_path):
    w = make_world(tmp_path, enabled=True)
    w.bridge._boot_id = lambda: "boot-2"
    assert await w.bridge.reset_on_new_boot() is True
    assert not w.state.view().enabled and w.oauth.calls == [("reboot", "boot")] and w.ssh.on is False
    assert w.events(ev.GrantsRevoked)[-1].reason == "reboot"
    assert await w.bridge.reset_on_new_boot() is False  # already OFF: idempotent


async def test_daemon_same_boot_stays_on_and_missing_boot_id_is_off(tmp_path):
    w = make_world(tmp_path, enabled=True)
    assert await w.bridge.reset_on_new_boot() is False and w.state.view().enabled
    w.store.write_state({"enabled": True, "panic_locked": False})  # legacy state: no boot id
    assert await w.bridge.reset_on_new_boot() is True and not w.state.view().enabled
