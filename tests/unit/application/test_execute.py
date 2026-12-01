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
    PanicLockedError,
    PolicyDeniedError,
    RateLimitedError,
)
from csb.ports import SshResult
from tests.fakes.executor import FakeExecutor
from tests.unit.application.world import (
    CALLER,
    OTHER,
    FailingExecutor,
    GatedExecutor,
    ScriptedChannel,
    make_cfg,
    make_world,
)

LS = ("ls", "/tmp")
WRITES, ALL = make_cfg(mode="writes"), make_cfg(mode="all")


async def ex(w, tool, alias, argv, caller=CALLER):
    return await w.execute.execute(tool=tool, alias=alias, argv=argv, reason=None, caller=caller)


async def approved(w, tool, alias, argv, verdict="granted"):
    t = asyncio.create_task(ex(w, tool, alias, argv))
    await w.channel.decide(await w.request_id(), verdict)
    return t


# ---- mode none (default): tools run immediately, no approval/classification code path ----
async def test_default_mode_runs_immediately_without_classification(tmp_path):
    w = make_world(tmp_path)
    r = await ex(w, "ssh_exec", "web-1", ("echo", "hi"))
    assert r["stdout"] == "hi\n" and "approval_id" not in r and len(w.ssh.calls) == 1
    assert w.channel.requests == [] and not w.events(ev.CommandClassified) and not w.events(ev.ApprovalRequested)
    assert w.execute._mode == "none" and w.execute._approvals is None


async def test_default_mode_ssh_read_and_deny_patterns_are_not_evaluated(tmp_path):
    w = make_world(tmp_path)
    assert (await ex(w, "ssh_read", "web-1", ("rm", "-rf", "x")))["exit_status"] in (0, 127)
    assert len(w.ssh.calls) == 1


async def test_run_goes_through_the_executor_with_config_limits_and_no_secrets(tmp_path):
    w = make_world(tmp_path)
    await ex(w, "ssh_exec", "web-1", ("echo", "hi"))
    req = w.ssh.calls[0]
    assert (req.alias, req.argv, req.timeout_s, req.max_output_bytes) == ("web-1", ("echo", "hi"), w.cfg.ssh.exec_timeout_s, w.cfg.ssh.max_output_bytes)
    assert set(type(req).__slots__) == {"alias", "argv", "timeout_s", "max_output_bytes"}  # no agent_sock / ticket


async def test_executor_off_or_unreachable_surface_as_is_no_fallback(tmp_path):
    w = make_world(tmp_path, ssh=FakeExecutor(("web-1", "prod-db"), on=False))
    with pytest.raises(BridgeDisabledError):
        await ex(w, "ssh_exec", "web-1", ("echo", "x"))
    assert w.events(ev.CommandFailed)[0].error_code == "bridge_disabled"
    w2 = make_world(tmp_path)
    w2.ssh.down = True
    with pytest.raises(CsbError) as e:
        await ex(w2, "ssh_exec", "web-1", ("echo", "x"))
    assert e.value.code == "executor_unavailable" and w2.ssh.calls == []


async def test_alias_outside_allowlist(tmp_path):
    w = make_world(tmp_path)
    with pytest.raises(AliasNotAllowedError):
        await ex(w, "ssh_exec", "nope", ("ls",))
    assert w.ssh.calls == []


async def test_bridge_disabled_and_panic_locked(tmp_path):
    w = make_world(tmp_path, enabled=False)
    with pytest.raises(BridgeDisabledError):
        await ex(w, "ssh_read", "web-1", LS)
    w.store.write_state({"enabled": True, "panic_locked": True})
    with pytest.raises(PanicLockedError):
        await ex(w, "ssh_read", "web-1", LS)


async def test_audit_failure_fails_closed(tmp_path):
    w = make_world(tmp_path, audit_fail=True)
    with pytest.raises(CsbError):
        await ex(w, "ssh_read", "web-1", LS)
    assert w.ssh.calls == []


async def test_audit_is_write_ahead_and_once(tmp_path):
    w = make_world(tmp_path)
    await ex(w, "ssh_exec", "web-1", ("echo", "hi"))
    a = w.audited()
    assert a.index("CommandRequested") < a.index("CommandStarted") < a.index("CommandCompleted")
    assert a.count("CommandRequested") == 1 and a.count("CommandStarted") == 1


async def test_rate_limit(tmp_path):
    w = make_world(tmp_path, cfg=make_cfg(rate=2))
    await ex(w, "ssh_read", "web-1", LS)
    await ex(w, "ssh_read", "web-1", LS)
    with pytest.raises(RateLimitedError):
        await ex(w, "ssh_read", "web-1", LS)
    assert w.events(ev.RateLimitHit)[0].caller_email == CALLER.email


async def test_rate_limit_is_per_caller(tmp_path):
    w = make_world(tmp_path, cfg=make_cfg(rate=1))
    await ex(w, "ssh_read", "web-1", LS)
    await ex(w, "ssh_read", "web-1", LS, OTHER)


async def test_max_concurrency_rejects(tmp_path):
    ssh = GatedExecutor()
    w = make_world(tmp_path, cfg=make_cfg(concurrent=1), ssh=ssh)
    first = asyncio.create_task(ex(w, "ssh_read", "web-1", LS))
    for _ in range(50):
        await asyncio.sleep(0)
    with pytest.raises(RateLimitedError):
        await ex(w, "ssh_read", "web-1", LS)
    ssh.gate.set()
    await first


async def test_ssh_failure_publishes_failed_not_rejected(tmp_path):
    w = make_world(tmp_path, ssh=FailingExecutor(("web-1",), on=True))
    with pytest.raises(CsbError) as e:
        await ex(w, "ssh_read", "web-1", LS)
    assert e.value.code == "ssh_timeout"
    assert w.events(ev.CommandFailed)[0].error_code == "ssh_timeout" and not w.events(ev.CommandRejected)


async def test_output_is_redacted_but_not_truncated_by_the_use_case(tmp_path):
    w = make_world(tmp_path)
    w.ssh.results[("cat", "f")] = SshResult(0, "password=hunter2\nok\n", "", False, 1)
    r = await ex(w, "ssh_exec", "web-1", ("cat", "f"))
    assert "hunter2" not in r["stdout"] and r["redacted"] is True and "ok" in r["stdout"]


# ---- mode writes ----
async def test_writes_read_class_runs_without_approval(tmp_path):
    w = make_world(tmp_path, cfg=WRITES)
    r = await ex(w, "ssh_read", "web-1", LS)
    assert "approval_id" not in r and w.channel.requests == [] and w.events(ev.CommandClassified)[0].command_class == "read"
    r = await ex(w, "ssh_exec", "web-1", ("ls", "/var"))  # a read-class command via ssh_exec is not gated either
    assert "approval_id" not in r and w.channel.requests == []


async def test_writes_exec_class_needs_approval_and_result_has_approval_id(tmp_path):
    w = make_world(tmp_path, cfg=WRITES)
    r = await (await approved(w, "ssh_exec", "web-1", ("echo", "hi")))
    assert r["stdout"] == "hi\n" and r["approval_id"]
    a = w.audited()
    assert a.index("CommandRequested") < a.index("ApprovalGranted") < a.index("CommandStarted") < a.index("CommandCompleted")
    assert a.count("CommandRequested") == 1 and a.count("ApprovalGranted") == 1


async def test_writes_ssh_read_with_exec_command_is_policy_denied_without_approval(tmp_path):
    w = make_world(tmp_path, cfg=WRITES)
    with pytest.raises(PolicyDeniedError):
        await ex(w, "ssh_read", "web-1", ("rm", "-rf", "x"))
    assert w.channel.requests == [] and w.events(ev.CommandRejected)[0].reason_code == "policy_denied"


async def test_writes_per_alias_read_pattern(tmp_path):
    w = make_world(tmp_path, cfg=WRITES)
    await ex(w, "ssh_read", "prod-db", ("hostname",))
    assert w.channel.requests == []
    t = asyncio.create_task(ex(w, "ssh_exec", "web-1", ("hostname",)))
    await w.channel.decide(await w.request_id(), "granted")
    await t  # `hostname` is read only for prod-db, so on web-1 it is exec-class


async def test_deny_pattern_blocks_even_exec(tmp_path):
    for cfg in (WRITES, ALL):
        w = make_world(tmp_path, cfg=cfg)
        with pytest.raises(PolicyDeniedError):
            await ex(w, "ssh_exec", "web-1", ("rm", "-rf", "/tmp"))
        assert w.channel.requests == [] and w.ssh.calls == []


# ---- mode all ----
async def test_all_even_reads_need_approval(tmp_path):
    w = make_world(tmp_path, cfg=ALL)
    r = await (await approved(w, "ssh_read", "web-1", LS))
    assert r["approval_id"] and len(w.ssh.calls) == 1


async def test_all_denied(tmp_path):
    w = make_world(tmp_path, cfg=ALL)
    t = await approved(w, "ssh_exec", "web-1", ("echo", "x"), "denied")
    with pytest.raises(ApprovalDeniedError):
        await t
    assert w.ssh.calls == [] and w.events(ev.ApprovalDenied)


async def test_all_expired(tmp_path):
    w = make_world(tmp_path, cfg=ALL, channels=[ScriptedChannel("cli", "expired")])
    with pytest.raises(ApprovalExpiredError):
        await ex(w, "ssh_exec", "web-1", ("echo", "x"))
    assert w.ssh.calls == [] and w.events(ev.ApprovalExpired)


async def test_unavailable_channel_denies(tmp_path):
    w = make_world(tmp_path, cfg=ALL, channels=[ScriptedChannel("cli", "unavailable")])
    with pytest.raises(ApprovalDeniedError):
        await ex(w, "ssh_exec", "web-1", ("echo", "x"))
    assert w.ssh.calls == []


async def test_decision_with_wrong_hash_is_denied(tmp_path):
    w = make_world(tmp_path, cfg=ALL, channels=[ScriptedChannel("cli", "granted", hash_override="0" * 64)])
    with pytest.raises(ApprovalDeniedError):
        await ex(w, "ssh_exec", "web-1", ("echo", "x"))
    assert w.ssh.calls == []


async def test_max_pending_approvals(tmp_path):
    w = make_world(tmp_path, cfg=ALL, wait_s=0.01)
    for _ in range(5):
        assert (await ex(w, "ssh_exec", "web-1", ("echo", "x")))["status"] == "pending"
    with pytest.raises(RateLimitedError):
        await ex(w, "ssh_exec", "web-1", ("echo", "x"))


async def test_pending_then_poll_resumes(tmp_path):
    w = make_world(tmp_path, cfg=ALL, wait_s=0.05)
    r = await ex(w, "ssh_exec", "web-1", ("echo", "late"))
    assert r["status"] == "pending"
    await w.channel.decide(r["approval_id"], "granted")
    out = await w.execute.poll(approval_id=r["approval_id"], caller=CALLER)
    assert out["stdout"] == "late\n" and out["approval_id"] == r["approval_id"]


async def test_poll_pending_stays_pending_and_foreign_caller_hidden(tmp_path):
    w = make_world(tmp_path, cfg=ALL, wait_s=0.01)
    r = await ex(w, "ssh_exec", "web-1", ("echo", "x"))
    assert (await w.execute.poll(approval_id=r["approval_id"], caller=CALLER))["status"] == "pending"
    with pytest.raises(ApprovalNotFoundError):
        await w.execute.poll(approval_id=r["approval_id"], caller=OTHER)
    with pytest.raises(ApprovalNotFoundError):
        await w.execute.poll(approval_id="nope", caller=CALLER)


async def test_poll_in_mode_none_finds_nothing(tmp_path):
    w = make_world(tmp_path)
    with pytest.raises(ApprovalNotFoundError):
        await w.execute.poll(approval_id="x", caller=CALLER)


async def test_poll_denied_and_consumed(tmp_path):
    w = make_world(tmp_path, cfg=ALL, wait_s=0.05)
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
    w = make_world(tmp_path, cfg=ALL)
    t = asyncio.create_task(ex(w, "ssh_exec", "web-1", ("echo", "x")))
    await w.request_id()
    await w.bridge.disable()
    with pytest.raises(CsbError):
        await t
    assert w.ssh.calls == []
