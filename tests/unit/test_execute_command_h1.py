"""H1 (ticket only after approval, fail closed) and §13 output redaction in ExecuteCommand."""
from __future__ import annotations

import hashlib

import pytest

from csb import events as ev
from csb.errors import BridgeLockedError, CsbError, TicketError
from csb.ports import SshResult
from tests.fakes.ticket_minter import FakeTicketMinter
from tests.unit.application.world import CALLER, ScriptedChannel, make_world

ARGV = ("echo", "hi")


async def run(w, tool="ssh_exec", alias="web-1", argv=ARGV, reason="because"):
    return await w.execute.execute(tool=tool, alias=alias, argv=argv, reason=reason, caller=CALLER)


def wired(tmp_path, minter=None, sock="/run/csb/agent.sock", **kw):
    w = make_world(tmp_path, channels=[ScriptedChannel("cli", "granted")], **kw)
    w.execute._minter = minter if minter is not None else FakeTicketMinter()
    w.execute._agent_sock = lambda: sock
    return w


async def test_h1_ticket_only_after_approval(tmp_path):
    m = FakeTicketMinter()
    w = make_world(tmp_path, channels=[ScriptedChannel("cli", "denied")])
    w.execute._minter = m
    with pytest.raises(CsbError):
        await run(w)
    assert m.minted == [] and w.ssh.calls == []


async def test_h1_ticket_minted_bound_to_approval_and_sent(tmp_path):
    m = FakeTicketMinter()
    w = wired(tmp_path, m)
    res = await run(w)
    assert res["exit_status"] == 0
    (alias, argv, rh), = m.minted
    assert (alias, argv) == ("web-1", ARGV)
    assert rh == hashlib.sha256(res["approval_id"].encode()).hexdigest()
    call = w.ssh.calls[0]
    assert call.ticket and call.ticket.split("-")[3] == rh and call.agent_sock == "/run/csb/agent.sock"
    issued = w.events(ev.TicketIssued)
    assert len(issued) == 1 and issued[0].approval_id == res["approval_id"] and issued[0].alias == "web-1"
    assert "0" * 64 not in repr(issued[0])  # no mac


async def test_h1_read_without_approval_ticket_hash_is_request_id(tmp_path):
    m = FakeTicketMinter()
    w = wired(tmp_path, m)
    await run(w, tool="ssh_read", alias="open-1", argv=("ls", "/tmp"))
    (_, _, rh), = m.minted
    req = w.events(ev.CommandRequested)[0]
    assert rh == hashlib.sha256(req.request_id.encode()).hexdigest()
    assert w.events(ev.TicketIssued)[0].approval_id is None


async def test_h1_mint_failure_fails_closed(tmp_path):
    w = wired(tmp_path, FakeTicketMinter(fail=TicketError("no key")))
    with pytest.raises(TicketError):
        await run(w)
    assert w.ssh.calls == []
    assert [e.reason_code for e in w.events(ev.CommandRejected)][-1] == "ticket_error"


async def test_h14_locked_mint_raises_no_ssh(tmp_path):
    w = wired(tmp_path, FakeTicketMinter(fail=BridgeLockedError("locked")))
    with pytest.raises(BridgeLockedError):
        await run(w)
    assert w.ssh.calls == []


async def test_h2_reason_reaches_book(tmp_path):
    w = wired(tmp_path)
    res = await run(w, reason="deploy fix")
    assert w.book.get(res["approval_id"]).reason == "deploy fix"


async def test_h13_redaction_stdout_stderr_flag(tmp_path):
    w = wired(tmp_path)
    w.ssh.results[ARGV] = SshResult(0, "ok password=hunter2 end\n", "token: abc123\n", False, 1)
    res = await run(w)
    assert "hunter2" not in res["stdout"] and "[REDACTED]" in res["stdout"]
    assert "abc123" not in res["stderr"] and res["redacted"] is True


async def test_h13_redaction_private_key_block(tmp_path):
    w = wired(tmp_path)
    key = "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----"
    w.ssh.results[ARGV] = SshResult(0, f"a\n{key}\nb", "", False, 1)
    res = await run(w)
    assert "AAAA" not in res["stdout"] and res["redacted"] is True


async def test_h13_redaction_clean_output_unchanged(tmp_path):
    w = wired(tmp_path)
    res = await run(w)
    assert res["stdout"] == "hi\n" and res["redacted"] is False
