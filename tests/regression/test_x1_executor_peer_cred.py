"""X1: SO_PEERCRED gate. Peer is checked BEFORE reading; service uid cannot set ON; strangers get nothing."""
import asyncio

import pytest
import pytest_asyncio

from tests.unit.executor.harness import OTHER, OWNER, ROOT, SVC, Env


@pytest_asyncio.fixture
async def env(tmp_path):
    e = await Env(tmp_path).start()
    yield e
    await e.stop()


@pytest.mark.parametrize("peer,allowed_on", [(OWNER, True), (ROOT, True), (SVC, False)])
async def test_set_on_true_only_owner_or_root(env, peer, allowed_on):
    r = await env.call({"v": 1, "op": "set_on", "on": True, "reason": "x"}, peer=peer)
    assert r["ok"] is allowed_on
    assert env.ex.read_state()[0] is allowed_on
    if not allowed_on:
        assert r["code"] == "access_denied"


async def test_service_may_turn_off_and_use(env):
    env.turn_on()
    assert (await env.call(env.exec_req(), peer=SVC))["ok"]
    assert (await env.call({"v": 1, "op": "probe", "alias": "web"}, peer=SVC))["ok"]
    assert (await env.call({"v": 1, "op": "set_on", "on": False, "reason": "idle"}, peer=SVC))["ok"]
    assert env.ex.read_state()[0] is False


@pytest.mark.parametrize("op", ["status", "exec", "probe", "set_on"])
async def test_stranger_closed_without_reply_and_audited(env, op):
    env.turn_on()
    body = {"status": {"v": 1, "op": "status"}, "exec": env.exec_req(), "probe": {"v": 1, "op": "probe", "alias": "web"},
            "set_on": {"v": 1, "op": "set_on", "on": True, "reason": ""}}[op]
    assert await env.call(body, peer=OTHER) is None
    assert env.ssh_calls() == []
    (rec,) = [x for x in env.audit_lines() if x["payload"].get("code") == "access_denied"]
    assert rec["payload"]["peer_uid"] == OTHER


async def test_stranger_is_rejected_before_any_byte_is_read(env):
    env.peer = OTHER
    r, wr = await asyncio.open_unix_connection(env.sock_path)
    assert await asyncio.wait_for(r.read(), 1.0) == b""  # closed at once; we sent nothing and did not wait for the 5 s frame timeout
    wr.close()


async def test_unknown_service_user_gets_no_service_rights(tmp_path):
    e = await Env(tmp_path).start()
    try:
        e.ex._uid_of = lambda n: {"owner": OWNER}.get(n)  # service user does not resolve
        e.turn_on()
        assert await e.call(e.exec_req(), peer=SVC) is None
        assert (await e.call(e.exec_req(), peer=OWNER))["ok"]
    finally:
        await e.stop()
