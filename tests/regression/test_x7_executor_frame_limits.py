"""X7: frame length/format limits; oversize closes without reply; no unbounded reads."""
import asyncio

import pytest
import pytest_asyncio

from csb.config.schema import EXECUTOR_MAX_REQUEST_BYTES
from csb.domain import exec_wire as w
from tests.unit.executor.harness import Env


@pytest_asyncio.fixture
async def env(tmp_path):
    e = await Env(tmp_path).start()
    e.turn_on()
    yield e
    await e.stop()


@pytest.mark.parametrize("n", [EXECUTOR_MAX_REQUEST_BYTES + 1, 2**31, 2**32 - 1, 0])
async def test_bad_length_closes_without_reply_and_without_reading_body(env, n):
    assert await env.raw(w.HEADER.pack(n)) == b""  # no body ever sent: must not wait for it
    assert env.ssh_calls() == []


async def test_max_size_frame_accepted_as_length(env):
    body = b'{"v":1,"op":"status","pad":"' + b"x" * (EXECUTOR_MAX_REQUEST_BYTES - 40) + b'"}'
    assert len(body) <= EXECUTOR_MAX_REQUEST_BYTES
    out = await env.raw(w.HEADER.pack(len(body)) + body)
    assert b'"ok":true' in out


async def test_truncated_body_dropped(env, monkeypatch):
    monkeypatch.setattr(w, "FRAME_TIMEOUT_S", 0.3)
    assert await env.raw(w.HEADER.pack(100) + b"{") == b""


async def test_slow_header_times_out(env, monkeypatch):
    monkeypatch.setattr(w, "FRAME_TIMEOUT_S", 0.3)
    r, wr = await asyncio.open_unix_connection(env.sock_path)
    wr.write(b"\x00")
    assert await asyncio.wait_for(r.read(), 5) == b""
    wr.close()


async def test_slow_body_times_out(env, monkeypatch):
    monkeypatch.setattr(w, "FRAME_TIMEOUT_S", 0.3)
    r, wr = await asyncio.open_unix_connection(env.sock_path)
    wr.write(w.HEADER.pack(50) + b"{")
    assert await asyncio.wait_for(r.read(), 5) == b""
    wr.close()


@pytest.mark.parametrize("body", [b"{", b"[]", b"null", b"\xff\xfe", b'{"v":1}', b'{"v":1,"op":"exec"}'])
async def test_malformed_replies_error_not_crash(env, body):
    out = await env.raw(w.HEADER.pack(len(body)) + body)
    assert b'"ok":false' in out
    assert (await env.call({"v": 1, "op": "status"}))["ok"]  # server still alive


async def test_garbage_flood_does_not_kill_server(env):
    await env.raw(b"\xff" * 100000)
    assert (await env.call({"v": 1, "op": "status"}))["ok"]


async def test_rejections_are_audited(env):
    await env.raw(w.HEADER.pack(EXECUTOR_MAX_REQUEST_BYTES + 1))
    assert any(x["type"] == "executor.rejected" for x in env.audit_lines())
