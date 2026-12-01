"""Executor wire contract (Amendment 13 §2-3) over a real unix socket with a fake ssh."""
import asyncio
import time

import pytest
import pytest_asyncio

from csb.domain import exec_wire as w
from tests.unit.executor.harness import OWNER, ROOT, SVC, Env


@pytest_asyncio.fixture
async def env(tmp_path):
    e = await Env(tmp_path).start()
    e.turn_on()
    yield e
    await e.stop()


async def test_status_exec_probe_happy(env):
    st = await env.call({"v": 1, "op": "status"})
    assert st["ok"] and st["on"] is True and st["aliases"] == ["db", "web"] and st["inflight"] == 0 and st["since"]
    r = await env.call(env.exec_req(["echo", "hi there"]))
    assert r["ok"] and r["exit_status"] == 0 and r["stdout"] == "ok\n" and r["truncated"] is False and r["duration_ms"] >= 0
    (c,) = env.ssh_calls()
    assert c["argv"][-4:] == ["-T", "--", "web", "echo 'hi there'"] and "ConnectTimeout=7" in c["argv"]
    r = await env.call({"v": 1, "op": "probe", "alias": "db"})
    assert r["ok"] and env.ssh_calls()[-1]["argv"][-2:] == ["db", "true"]


async def test_spawn_env_is_minimal(env):
    await env.call(env.exec_req())
    assert set(env.runs[0]["env"]) == {"PATH", "HOME", "LANG"}


async def test_ssh_auth_sock_only_from_config(tmp_path):
    e = await Env(tmp_path, auth_sock="/run/agent.sock").start()
    e.turn_on()
    try:
        await e.call(e.exec_req())
        assert e.runs[0]["env"]["SSH_AUTH_SOCK"] == "/run/agent.sock"
    finally:
        await e.stop()


async def test_set_on_off_roundtrip(tmp_path):
    e = await Env(tmp_path).start()
    try:
        assert (await e.call({"v": 1, "op": "set_on", "on": True, "reason": "t"}, peer=OWNER)) == {"ok": True, "on": True}
        assert (await e.call({"v": 1, "op": "status"}))["on"] is True
        assert (await e.call({"v": 1, "op": "set_on", "on": False, "reason": "idle"}, peer=SVC))["ok"]
        assert (await e.call({"v": 1, "op": "status"}))["on"] is False
    finally:
        await e.stop()


@pytest.mark.parametrize("mode,code", [("hostkey", "host_key_mismatch"), ("fail255", "ssh_error")])
async def test_ssh_failures_map_to_codes(env, mode, code):
    env.set_ssh_mode(mode)
    r = await env.call(env.exec_req())
    assert r["ok"] is False and r["code"] == code
    if mode == "hostkey":
        assert "ssh web" in r["message"]


async def test_remote_exit_status_passthrough(env):
    env.ssh.write_text(env.ssh.read_text().replace('print("ok"); sys.exit(0)', 'print("no"); sys.exit(7)'))
    r = await env.call(env.exec_req())
    assert r["ok"] and r["exit_status"] == 7


async def test_timeout_code_and_group_killed(env):
    env.set_ssh_mode("hang")
    t = time.monotonic()
    r = await env.call(env.exec_req(timeout_s=1))
    assert r["code"] == "ssh_timeout" and time.monotonic() - t < 8


async def test_output_cap_truncates(env):
    env.set_ssh_mode("flood")
    r = await env.call(env.exec_req(max_output_bytes=2048))
    assert r["ok"] and r["truncated"] is True and len(r["stdout"]) == 2048


async def test_overload_executor_unavailable(tmp_path):
    e = await Env(tmp_path, mode="hang", max_concurrent=1).start()
    e.turn_on()
    try:
        first = asyncio.ensure_future(e.call(e.exec_req(timeout_s=2)))
        for _ in range(100):
            if e.ex.inflight == 1:
                break
            await asyncio.sleep(0.05)
        r = await e.call(e.exec_req())
        assert r["code"] == "executor_unavailable" and r["message"] == "overloaded"
        assert (await first)["code"] == "ssh_timeout"
        assert e.ex.inflight == 0
    finally:
        await e.stop()


@pytest.mark.parametrize("patch,code", [
    ({"alias": "nope"}, "alias_not_allowed"), ({"alias": "web;id"}, "alias_not_allowed"),
    ({"argv": []}, "ssh_error"), ({"argv": ["a\0"]}, "ssh_error"), ({"v": 2}, "executor_unavailable"),
    ({"op": "bogus"}, "executor_unavailable"), ({"timeout_s": 0}, "ssh_error"),
])
async def test_validation_errors(env, patch, code):
    r = await env.call({**env.exec_req(), **patch})
    assert r["ok"] is False and r["code"] == code and env.ssh_calls() == []


async def test_malformed_frames_reply_error(env):
    for body in (b"{", b"[]", b"\xff"):
        out = await env.raw(w.HEADER.pack(len(body)) + body)
        assert b"executor_unavailable" in out


async def test_one_request_per_connection(env):
    two = w.encode_frame({"v": 1, "op": "status"}) * 2
    out = await env.raw(two)
    (n,) = w.HEADER.unpack(out[:4])
    assert len(out) == 4 + n  # exactly one reply


async def test_slow_client_dropped(env, monkeypatch):
    monkeypatch.setattr(w, "FRAME_TIMEOUT_S", 0.3)
    assert await env.raw(b"\x00\x00") == b""


async def test_concurrent_requests_parallel(env):
    env.set_ssh_mode("echo")
    rs = await asyncio.gather(*(env.call(env.exec_req()) for _ in range(4)))
    assert all(r["ok"] for r in rs)


async def test_root_peer_allowed(env):
    assert (await env.call({"v": 1, "op": "set_on", "on": True, "reason": "r"}, peer=ROOT))["ok"]
