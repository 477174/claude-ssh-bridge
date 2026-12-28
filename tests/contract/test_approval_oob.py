from __future__ import annotations

import asyncio
import os
import stat
from datetime import UTC, datetime, timedelta

import pytest

from csb.adapters.approval_oob import CliApprovalChannel, approval_ops
from csb.adapters.control_socket import ControlSocketServer, control_request
from csb.errors import ApprovalNotFoundError
from csb.ports import ApprovalRequest


class _Clock:
    def now(self):
        return datetime.now(UTC)
    def monotonic(self):
        return 0.0
    async def sleep(self, s):
        await asyncio.sleep(s)


def _req(i="abcdef123456", ttl=30):
    return ApprovalRequest(i, "h" * 64, "req-1", "web-1", ("ls", "-l"), datetime.now(UTC) + timedelta(seconds=ttl))


async def test_decide_grant_and_persist(tmp_path):
    ch = CliApprovalChannel(tmp_path, _Clock())
    t = asyncio.create_task(ch.request(_req()))
    await asyncio.sleep(0.05)
    assert stat.S_IMODE((tmp_path / "pending.json").stat().st_mode) == 0o600
    assert "abcdef123456" in (tmp_path / "pending.json").read_text()
    await ch.decide("abcdef", "granted", "uid:1")
    d = await t
    assert d.verdict == "granted" and d.channel == "cli" and d.request_hash == "h" * 64
    assert ch.pending() == [] and (tmp_path / "pending.json").read_text() == "[]"


async def test_deny_and_expire(tmp_path):
    ch = CliApprovalChannel(tmp_path, _Clock())
    t = asyncio.create_task(ch.request(_req()))
    await asyncio.sleep(0.05)
    await ch.decide("abcdef", "denied", "uid:1")
    assert (await t).verdict == "denied"
    assert (await ch.request(_req(ttl=0.1))).verdict == "expired"


async def test_prefix_rules_and_cancel(tmp_path):
    ch = CliApprovalChannel(tmp_path, _Clock())
    t1 = asyncio.create_task(ch.request(_req("abcdef111")))
    t2 = asyncio.create_task(ch.request(_req("abcdef222")))
    await asyncio.sleep(0.05)
    for bad in ("abc", "abcdef", "zzzzzz"):
        with pytest.raises(ApprovalNotFoundError):
            await ch.decide(bad, "granted", "u")
    await ch.cancel("abcdef111")
    await ch.cancel("abcdef222")
    for t in (t1, t2):
        with pytest.raises(asyncio.CancelledError):
            await t


async def test_control_socket_roundtrip_and_perms(tmp_path, short_tmp):
    ch = CliApprovalChannel(tmp_path, _Clock())
    sock = short_tmp / "run" / "c.sock"
    srv = ControlSocketServer(sock, approval_ops(ch))
    await srv.start()
    try:
        assert stat.S_IMODE(sock.stat().st_mode) == 0o600
        t = asyncio.create_task(ch.request(_req()))
        await asyncio.sleep(0.05)
        r = await control_request(sock, "pending")
        assert r["ok"] and r["data"][0]["argv"] == ["ls", "-l"]
        r = await control_request(sock, "approve", {"id": "abcdef"})
        assert r["ok"]
        assert (await t).approver == f"uid:{os.getuid()}"
        r = await control_request(sock, "approve", {"id": "abcdef"})
        assert not r["ok"] and r["error"]["code"] == "approval_not_found"
        assert (await control_request(sock, "nope"))["error"]["code"] == "bad_request"
    finally:
        await srv.stop()
    assert not sock.exists()


async def test_control_socket_rejects_foreign_uid(tmp_path, short_tmp):
    ch = CliApprovalChannel(tmp_path, _Clock())
    sock = short_tmp / "c.sock"
    srv = ControlSocketServer(sock, approval_ops(ch), allowed_uids={os.getuid() + 1})
    await srv.start()
    try:
        r = await control_request(sock, "pending")
        assert not r["ok"] and r["error"]["code"] == "access_denied"
    finally:
        await srv.stop()


@pytest.mark.skipif(os.geteuid() != 0, reason="N/A: needs root (chown)")
def test_d5_pending_json_keeps_state_dir_owner(tmp_path):
    os.chown(tmp_path, 12345, 23456)
    CliApprovalChannel(tmp_path, _Clock())
    st = os.stat(tmp_path / "pending.json")
    assert (st.st_uid, st.st_gid) == (12345, 23456)


async def test_shared_socket_is_world_connectable_only_inside_a_closed_dir(short_tmp):
    closed, opened = short_tmp / "closed", short_tmp / "opened"
    closed.mkdir(mode=0o750)
    opened.mkdir()
    opened.chmod(0o755)
    for d, mode in ((closed, 0o666), (opened, 0o600)):
        d.chmod(d.stat().st_mode)
        srv = ControlSocketServer(d / "c.sock", {}, shared=True)
        await srv.start()
        try:
            assert stat.S_IMODE((d / "c.sock").stat().st_mode) == mode
        finally:
            await srv.stop()
