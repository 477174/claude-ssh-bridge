"""ExecutorClient (SshExecutor + ExecutorControl) against a real unix-socket server speaking wire v1 (CONTRACT-AMENDMENT-13 §2)."""
from __future__ import annotations

import asyncio
import struct

import pytest

from csb.adapters.executor_client import ExecutorClient
from csb.errors import (
    AccessDeniedError,
    AliasNotAllowedError,
    BridgeDisabledError,
    ExecutorUnavailableError,
    HostKeyMismatchError,
    SshError,
    SshTimeoutError,
)
from csb.ports import ExecutorControl, SshExecutor, SshRequest
from tests.fakes.executor import FakeExecutorServer, err, frame
from tests.fakes.samples import T0

REQ = SshRequest("web-1", ("echo", "a b; $(x)"), 30, 4096)


@pytest.fixture
def sock(short_tmp):
    return short_tmp / "ex.sock"


def test_implements_both_ports(sock):
    c = ExecutorClient(sock)
    assert isinstance(c, SshExecutor) and isinstance(c, ExecutorControl)


async def test_exec_request_shape_and_result(sock):
    async with FakeExecutorServer(sock) as srv:
        r = await ExecutorClient(sock).run(REQ)
    assert (r.exit_status, r.stdout, r.stderr, r.truncated, r.duration_ms) == (0, "hi\n", "", False, 3)
    assert srv.requests == [{"v": 1, "op": "exec", "alias": "web-1", "argv": ["echo", "a b; $(x)"], "timeout_s": 30, "max_output_bytes": 4096}]


async def test_argv_is_sent_verbatim_no_local_quoting_no_secrets(sock):
    async with FakeExecutorServer(sock) as srv:
        await ExecutorClient(sock).run(SshRequest("web-1", ("sh", "-c", "echo 'x'; ls\n"), 5, 1024))
    body = srv.requests[0]
    assert body["argv"] == ["sh", "-c", "echo 'x'; ls\n"] and set(body) == {"v", "op", "alias", "argv", "timeout_s", "max_output_bytes"}


async def test_probe_request(sock):
    async with FakeExecutorServer(sock) as srv:
        r = await ExecutorClient(sock).probe("web-1")
    assert r.exit_status == 0 and srv.requests == [{"v": 1, "op": "probe", "alias": "web-1"}]


async def test_status(sock):
    async with FakeExecutorServer(sock) as srv:
        st = await ExecutorClient(sock).status()
    assert (st.on, st.since, st.aliases, st.inflight) == (True, T0, ("web-1",), 0) and srv.requests == [{"v": 1, "op": "status"}]


async def test_status_without_since(sock):
    async with FakeExecutorServer(sock, lambda r: {"ok": True, "on": False, "since": None, "aliases": [], "inflight": 2}):
        st = await ExecutorClient(sock).status()
    assert st.on is False and st.since is None and st.inflight == 2


async def test_set_on_request(sock):
    async with FakeExecutorServer(sock) as srv:
        c = ExecutorClient(sock)
        await c.set_on(True, reason="csb on")
        await c.set_on(False, reason="idle")
    assert srv.requests == [{"v": 1, "op": "set_on", "on": True, "reason": "csb on"}, {"v": 1, "op": "set_on", "on": False, "reason": "idle"}]


@pytest.mark.parametrize("code,exc", [
    ("bridge_disabled", BridgeDisabledError), ("alias_not_allowed", AliasNotAllowedError), ("ssh_error", SshError),
    ("ssh_timeout", SshTimeoutError), ("host_key_mismatch", HostKeyMismatchError), ("access_denied", AccessDeniedError),
    ("executor_unavailable", ExecutorUnavailableError), ("something_new", ExecutorUnavailableError), ("", ExecutorUnavailableError),
])
async def test_error_code_mapping(sock, code, exc):
    async with FakeExecutorServer(sock, lambda r: err(code, "boom")):
        with pytest.raises(exc) as e:
            await ExecutorClient(sock).run(REQ)
    assert type(e.value) is exc


async def test_every_op_maps_errors(sock):
    async with FakeExecutorServer(sock, lambda r: err("access_denied")):
        c = ExecutorClient(sock)
        for call in (c.probe("web-1"), c.status(), c.set_on(True, reason="x")):
            with pytest.raises(AccessDeniedError):
                await call


async def test_socket_missing_is_executor_unavailable_fail_closed(sock):
    with pytest.raises(ExecutorUnavailableError, match="csb-executor.socket"):
        await ExecutorClient(sock).run(REQ)


async def test_socket_refused(short_tmp):
    import socket
    p = short_tmp / "dead.sock"
    s = socket.socket(socket.AF_UNIX)
    s.bind(str(p))
    s.close()  # a stale socket file nobody listens on
    with pytest.raises(ExecutorUnavailableError):
        await ExecutorClient(p).status()


async def test_connection_closed_without_reply(sock):
    async with FakeExecutorServer(sock) as srv:
        srv.raw = b""
        with pytest.raises(ExecutorUnavailableError, match="protocol"):
            await ExecutorClient(sock).run(REQ)


@pytest.mark.parametrize("raw", [
    struct.pack(">I", 5) + b"{bad}", struct.pack(">I", 2) + b"[]", struct.pack(">I", 10) + b"{}",
    struct.pack(">I", 0xFFFFFFFF),
])
async def test_malformed_or_oversized_reply(sock, raw):
    async with FakeExecutorServer(sock) as srv:
        srv.raw = raw
        with pytest.raises(ExecutorUnavailableError):
            await ExecutorClient(sock).run(REQ)


async def test_ok_reply_missing_fields_is_unavailable(sock):
    async with FakeExecutorServer(sock, lambda r: {"ok": True, "stdout": "x"}):
        with pytest.raises(ExecutorUnavailableError, match="malformed"):
            await ExecutorClient(sock).run(REQ)
        with pytest.raises(ExecutorUnavailableError):
            await ExecutorClient(sock).status()


async def test_reply_timeout(sock):
    async def hang(r, w):
        try:
            await asyncio.sleep(5)
        finally:
            w.close()  # py3.12 wait_closed() waits for every server-side transport
    srv = await asyncio.start_unix_server(hang, path=str(sock))
    try:
        with pytest.raises(ExecutorUnavailableError):
            await ExecutorClient(sock)._call({"op": "status"}, 0.2)
    finally:
        srv.close()
        await srv.wait_closed()


async def test_request_larger_than_wire_limit_is_refused_locally(sock):
    big = SshRequest("web-1", ("x" * 200000,), 5, 1024)
    async with FakeExecutorServer(sock) as srv:
        with pytest.raises(SshError, match="too large"):
            await ExecutorClient(sock).run(big)
    assert srv.requests == []


async def test_one_request_per_connection_concurrent_calls(sock):
    async with FakeExecutorServer(sock) as srv:
        c = ExecutorClient(sock)
        rs = await asyncio.gather(*(c.run(REQ) for _ in range(5)))
    assert len(rs) == 5 and len(srv.requests) == 5


def test_frame_helper_is_big_endian_length_prefixed():
    f = frame({"a": 1})
    assert struct.unpack(">I", f[:4])[0] == len(f) - 4
