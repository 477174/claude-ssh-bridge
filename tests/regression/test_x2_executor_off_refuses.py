"""X2: OFF (default, missing/corrupt/loose state) => bridge_disabled, no ssh is ever spawned."""
import pytest
import pytest_asyncio

from tests.unit.executor.harness import OWNER, SVC, Env


@pytest_asyncio.fixture
async def env(tmp_path):
    e = await Env(tmp_path).start()
    yield e
    await e.stop()


def reqs(env):
    return [env.exec_req(), {"v": 1, "op": "probe", "alias": "web"}]


async def test_default_is_off(env):
    for r in reqs(env):
        out = await env.call(r)
        assert out["ok"] is False and out["code"] == "bridge_disabled"
    assert env.ssh_calls() == [] and env.runs == []
    assert (await env.call({"v": 1, "op": "status"}))["on"] is False


@pytest.mark.parametrize("junk", ["{", "[]", '{"on":"true"}', '{"since":"x"}', ""])
async def test_corrupt_state_is_off(env, junk):
    env.state.parent.mkdir(parents=True)
    env.state.write_text(junk)
    env.state.chmod(0o600)
    assert (await env.call(env.exec_req()))["code"] == "bridge_disabled"
    assert env.ssh_calls() == []


async def test_world_readable_state_is_off(env):
    env.turn_on()
    env.state.chmod(0o644)
    assert (await env.call(env.exec_req()))["code"] == "bridge_disabled"


async def test_on_then_service_off_then_refused(env):
    await env.call({"v": 1, "op": "set_on", "on": True, "reason": "t"}, peer=OWNER)
    assert (await env.call(env.exec_req(), peer=SVC))["ok"]
    await env.call({"v": 1, "op": "set_on", "on": False, "reason": "idle"}, peer=SVC)
    assert (await env.call(env.exec_req()))["code"] == "bridge_disabled"
    assert len(env.ssh_calls()) == 1


async def test_off_check_precedes_alias_check(env):
    assert (await env.call(env.exec_req(alias="nope")))["code"] == "bridge_disabled"


async def test_off_refusal_is_audited(env):
    await env.call(env.exec_req())
    assert any(x["payload"].get("code") == "bridge_disabled" for x in env.audit_lines())
