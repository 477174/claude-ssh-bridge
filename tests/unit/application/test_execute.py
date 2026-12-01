import asyncio

import pytest

from csb import events as ev
from csb.errors import (
    AliasNotAllowedError,
    ApprovalDeniedError,
    ApprovalExpiredError,
    ApprovalNotFoundError,
    ApprovalReplayError,
    BridgeDisabledError,
    CsbError,
    EgressMismatchError,
    PanicLockedError,
    PolicyDeniedError,
    RateLimitedError,
)
from tests.unit.application.world import (
    CALLER,
    OTHER,
    FailingSsh,
    GatedSsh,
    ScriptedChannel,
    make_cfg,
    make_world,
)

LS = ("ls", "/tmp")


async def ex(w, tool, alias, argv, caller=CALLER):
    return await w.execute.execute(tool=tool, alias=alias, argv=argv, reason=None, caller=caller)


async def approved(w, tool, alias, argv, verdict="granted"):
    t = asyncio.create_task(ex(w, tool, alias, argv))
    await w.channel.decide(await w.request_id(), verdict)
    return t


async def test_read_without_approval_skips_approval(tmp_path):
    w = make_world(tmp_path)
    r = await ex(w, "ssh_read", "open-1", LS)
    assert r["exit_status"] in (0, 127) and "approval_id" not in r
    assert w.channel.requests == [] and len(w.ssh.calls) == 1


async def test_read_needs_approval_by_default_and_result_has_approval_id(tmp_path):
    w = make_world(tmp_path)
    r = await (await approved(w, "ssh_read", "web-1", LS))
    assert r["approval_id"] and len(w.ssh.calls) == 1


async def test_exec_approved_runs_and_audits_write_ahead(tmp_path):
    w = make_world(tmp_path)
    r = await (await approved(w, "ssh_exec", "web-1", ("echo", "hi")))
    assert r["stdout"] == "hi\n" and r["approval_id"]
    a = w.audited()
    assert a.index("CommandRequested") < a.index("ApprovalGranted") < a.index("CommandStarted") < a.index("CommandCompleted")
    assert a.count("CommandRequested") == 1  # write-ahead events are not audited twice
    assert a.count("CommandStarted") == 1 and a.count("ApprovalGranted") == 1


async def test_exec_denied(tmp_path):
    w = make_world(tmp_path)
    t = await approved(w, "ssh_exec", "web-1", ("echo", "x"), "denied")
    with pytest.raises(ApprovalDeniedError):
        await t
    assert w.ssh.calls == [] and w.events(ev.ApprovalDenied)


async def test_exec_expired(tmp_path):
    w = make_world(tmp_path, channels=[ScriptedChannel("cli", "expired")])
    with pytest.raises(ApprovalExpiredError):
        await ex(w, "ssh_exec", "web-1", ("echo", "x"))
    assert w.ssh.calls == [] and w.events(ev.ApprovalExpired)


async def test_unavailable_channel_falls_back_to_next(tmp_path):
    first, second = ScriptedChannel("elicitation", "unavailable"), ScriptedChannel("cli", "granted")
    w = make_world(tmp_path, channels=[first, second])
    r = await ex(w, "ssh_exec", "web-1", ("echo", "x"))
    assert len(first.requests) == 1 and len(second.requests) == 1 and r["approval_id"]


async def test_all_channels_unavailable_denies(tmp_path):
    w = make_world(tmp_path, channels=[ScriptedChannel("elicitation", "unavailable")])
    with pytest.raises(ApprovalDeniedError):
        await ex(w, "ssh_exec", "web-1", ("echo", "x"))
    assert w.ssh.calls == []


async def test_decision_with_wrong_hash_is_denied(tmp_path):
    w = make_world(tmp_path, channels=[ScriptedChannel("cli", "granted", hash_override="0" * 64)])
    with pytest.raises(ApprovalDeniedError):
        await ex(w, "ssh_exec", "web-1", ("echo", "x"))
    assert w.ssh.calls == []


async def test_ssh_read_with_exec_command_is_policy_denied_without_approval(tmp_path):
    w = make_world(tmp_path)
    with pytest.raises(PolicyDeniedError):
        await ex(w, "ssh_read", "open-1", ("rm", "-rf", "x"))
    assert w.channel.requests == [] and w.events(ev.CommandRejected)[0].reason_code == "policy_denied"


async def test_deny_pattern_blocks_even_exec(tmp_path):
    w = make_world(tmp_path)
    with pytest.raises(PolicyDeniedError):
        await ex(w, "ssh_exec", "web-1", ("rm", "-rf", "/tmp"))
    assert w.channel.requests == []


async def test_alias_outside_allowlist(tmp_path):
    w = make_world(tmp_path)
    with pytest.raises(AliasNotAllowedError):
        await ex(w, "ssh_exec", "nope", ("ls",))


async def test_egress_mismatch_refuses_only_that_alias(tmp_path):
    w = make_world(tmp_path)
    with pytest.raises(EgressMismatchError) as ei:
        await ex(w, "ssh_read", "bad-egress", LS)
    assert ei.value.details["reason"] == "mismatch"
    assert (await ex(w, "ssh_read", "open-1", LS))["exit_status"] in (0, 127)


async def test_egress_unknown_ip_refused(tmp_path):
    w = make_world(tmp_path, egress_ip=None)
    with pytest.raises(EgressMismatchError) as ei:
        await ex(w, "ssh_read", "open-1", LS)
    assert ei.value.details["reason"] == "unknown"


async def test_bridge_disabled_and_panic_locked(tmp_path):
    w = make_world(tmp_path, enabled=False)
    with pytest.raises(BridgeDisabledError):
        await ex(w, "ssh_read", "open-1", LS)
    w.store.write_state({"enabled": True, "panic_locked": True})
    with pytest.raises(PanicLockedError):
        await ex(w, "ssh_read", "open-1", LS)


async def test_audit_failure_fails_closed(tmp_path):
    w = make_world(tmp_path, audit_fail=True)
    with pytest.raises(CsbError):
        await ex(w, "ssh_read", "open-1", LS)
    assert w.ssh.calls == []


async def test_rate_limit(tmp_path):
    w = make_world(tmp_path, cfg=make_cfg(rate=2))
    await ex(w, "ssh_read", "open-1", LS)
    await ex(w, "ssh_read", "open-1", LS)
    with pytest.raises(RateLimitedError):
        await ex(w, "ssh_read", "open-1", LS)
    assert w.events(ev.RateLimitHit)[0].caller_email == CALLER.email


async def test_rate_limit_is_per_caller(tmp_path):
    w = make_world(tmp_path, cfg=make_cfg(rate=1))
    await ex(w, "ssh_read", "open-1", LS)
    await ex(w, "ssh_read", "open-1", LS, OTHER)


async def test_max_concurrency_rejects(tmp_path):
    ssh = GatedSsh()
    w = make_world(tmp_path, cfg=make_cfg(concurrent=1), ssh=ssh)
    first = asyncio.create_task(ex(w, "ssh_read", "open-1", LS))
    for _ in range(50):
        await asyncio.sleep(0)
    with pytest.raises(RateLimitedError):
        await ex(w, "ssh_read", "open-1", LS)
    ssh.gate.set()
    await first


async def test_max_pending_approvals(tmp_path):
    w = make_world(tmp_path, wait_s=0.01)
    for _ in range(5):
        assert (await ex(w, "ssh_exec", "web-1", ("echo", "x")))["status"] == "pending"
    with pytest.raises(RateLimitedError):
        await ex(w, "ssh_exec", "web-1", ("echo", "x"))


async def test_ssh_failure_publishes_failed_not_rejected(tmp_path):
    w = make_world(tmp_path, ssh=FailingSsh(known=("open-1",)))
    with pytest.raises(CsbError) as e:
        await ex(w, "ssh_read", "open-1", LS)
    assert e.value.code == "ssh_timeout"
    assert w.events(ev.CommandFailed)[0].error_code == "ssh_timeout" and not w.events(ev.CommandRejected)


async def test_pending_then_poll_resumes(tmp_path):
    w = make_world(tmp_path, wait_s=0.05)
    r = await ex(w, "ssh_exec", "web-1", ("echo", "late"))
    assert r["status"] == "pending"
    await w.channel.decide(r["approval_id"], "granted")
    out = await w.execute.poll(approval_id=r["approval_id"], caller=CALLER)
    assert out["stdout"] == "late\n" and out["approval_id"] == r["approval_id"]


async def test_poll_pending_stays_pending_and_foreign_caller_hidden(tmp_path):
    w = make_world(tmp_path, wait_s=0.01)
    r = await ex(w, "ssh_exec", "web-1", ("echo", "x"))
    assert (await w.execute.poll(approval_id=r["approval_id"], caller=CALLER))["status"] == "pending"
    with pytest.raises(ApprovalNotFoundError):
        await w.execute.poll(approval_id=r["approval_id"], caller=OTHER)
    with pytest.raises(ApprovalNotFoundError):
        await w.execute.poll(approval_id="nope", caller=CALLER)


async def test_poll_denied_and_consumed(tmp_path):
    w = make_world(tmp_path, wait_s=0.05)
    r = await ex(w, "ssh_exec", "web-1", ("echo", "x"))
    await w.channel.decide(r["approval_id"], "denied")
    with pytest.raises(ApprovalDeniedError):
        await w.execute.poll(approval_id=r["approval_id"], caller=CALLER)
    r2 = await ex(w, "ssh_exec", "web-1", ("echo", "y"))
    await w.channel.decide(r2["approval_id"], "granted")
    await w.execute.poll(approval_id=r2["approval_id"], caller=CALLER)
    with pytest.raises(ApprovalReplayError):
        await w.execute.poll(approval_id=r2["approval_id"], caller=CALLER)


async def test_bridge_disable_cancels_pending_approval(tmp_path):
    w = make_world(tmp_path)
    t = asyncio.create_task(ex(w, "ssh_exec", "web-1", ("echo", "x")))
    await w.request_id()
    await w.bridge.disable()
    with pytest.raises(CsbError):
        await t
    assert w.ssh.calls == []


async def test_approval_notification_pushed_and_cancel_called_on_other_channels(tmp_path):
    a, b = ScriptedChannel("elicitation", "granted"), ScriptedChannel("cli", "granted")
    w = make_world(tmp_path, channels=[a, b], grant_channels=("cli", "elicitation"), allow_inline=lambda alias: True)  # H2: inline grant is opt-in
    await ex(w, "ssh_exec", "web-1", ("echo", "x"))
    assert any(n.title.startswith("csb approval:") and n.approval_id for n in w.notifier.sent)
    assert bool(a.cancelled) != bool(b.cancelled)  # H2: channels are asked concurrently; exactly one (the loser) is cancelled
