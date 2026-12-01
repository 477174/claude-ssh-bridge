"""T8: replayed approval / approval for a different command is never executed."""
import asyncio
from dataclasses import replace

import pytest

from csb.errors import ApprovalDeniedError, ApprovalReplayError
from tests.unit.application.world import CALLER, ScriptedChannel, make_cfg, make_world

ALL = make_cfg(mode="all")  # approvals exist only when approval.mode != none

ARGV = ("echo", "approved")


async def exec_(w, argv=ARGV):
    return await w.execute.execute(tool="ssh_exec", alias="web-1", argv=argv, reason=None, caller=CALLER)


async def test_t8_replayed_approval(tmp_path):
    w = make_world(tmp_path, cfg=ALL, wait_s=0.05)
    pending = await exec_(w)
    await w.channel.decide(pending["approval_id"], "granted")
    first = await w.execute.poll(approval_id=pending["approval_id"], caller=CALLER)
    assert first["stdout"] == "approved\n"
    with pytest.raises(ApprovalReplayError):
        await w.execute.poll(approval_id=pending["approval_id"], caller=CALLER)
    assert len(w.ssh.calls) == 1


async def test_t8_concurrent_double_poll_runs_once(tmp_path):
    w = make_world(tmp_path, cfg=ALL, wait_s=0.05)
    pending = await exec_(w)
    await w.channel.decide(pending["approval_id"], "granted")
    res = await asyncio.gather(*(w.execute.poll(approval_id=pending["approval_id"], caller=CALLER) for _ in range(3)),
                               return_exceptions=True)
    assert sum(isinstance(r, dict) for r in res) == 1 and sum(isinstance(r, ApprovalReplayError) for r in res) == 2
    assert len(w.ssh.calls) == 1


async def test_t8_approval_for_other_argv_is_refused_before_spawn(tmp_path):
    w = make_world(tmp_path, cfg=ALL, channels=[ScriptedChannel("cli", "granted")])
    await exec_(w)
    entry = next(iter(w.book._items.values()))
    w.book.set(replace(entry.approval, state="GRANTED"))  # re-arm: attacker swaps argv, keeps approval id
    w.ssh.calls.clear()
    with pytest.raises(ApprovalDeniedError):
        await w.execute._run(entry.approval.request_id, "web-1", ("echo", "evil"), entry)
    assert w.ssh.calls == []


async def test_t8_channel_decision_bound_to_request_hash(tmp_path):
    w = make_world(tmp_path, cfg=ALL, channels=[ScriptedChannel("cli", "granted", hash_override="f" * 64)])
    with pytest.raises(ApprovalDeniedError):
        await exec_(w)
    assert w.ssh.calls == []


async def test_t8_expired_grant_cannot_be_consumed(tmp_path):
    from csb.errors import ApprovalExpiredError
    w = make_world(tmp_path, cfg=ALL, wait_s=0.05)
    pending = await exec_(w)
    await w.channel.decide(pending["approval_id"], "granted")
    await asyncio.sleep(0.01)
    w.clock.advance(w.cfg.approval.ttl_s + 1)
    with pytest.raises(ApprovalExpiredError):
        await w.execute.poll(approval_id=pending["approval_id"], caller=CALLER)
    assert w.ssh.calls == []
