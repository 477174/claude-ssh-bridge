from datetime import timedelta

import pytest

from csb import events as ev
from csb.errors import CsbError
from tests.fakes.samples import T0
from tests.unit.application.world import make_world

AT = T0
SAMPLES = [
    ev.CommandRequested(at=AT, alias="a", argv=("ls",), caller_email="x", tool="ssh_read"),
    ev.CommandClassified(at=AT, alias="a", argv=("ls",), command_class="read", matched_rule=None, request_hash="h"),
    ev.CommandRejected(at=AT, alias="a", reason_code="policy_denied"),
    ev.ApprovalRequested(at=AT, approval_id="id12345678", alias="a", argv=("ls",), request_hash="h",
                         expires_at=AT + timedelta(seconds=5), channels=("cli",)),
    ev.ApprovalGranted(at=AT, approval_id="i", request_hash="h", channel="cli", approver="me"),
    ev.ApprovalDenied(at=AT, approval_id="i", request_hash="h", channel="cli", approver="me"),
    ev.ApprovalExpired(at=AT, approval_id="i", request_hash="h"),
    ev.CommandStarted(at=AT, alias="a", argv=("ls",)),
    ev.CommandCompleted(at=AT, alias="a", exit_status=0, duration_ms=1, stdout_bytes=0, stderr_bytes=0, truncated=False),
    ev.CommandFailed(at=AT, alias="a", error_code="ssh_error", duration_ms=1),
    ev.BridgeEnabled(at=AT), ev.BridgeDisabled(at=AT), ev.PanicTriggered(at=AT),
    ev.AccessDenied(at=AT, reason_code="invalid_token"),
    ev.ConfigDriftDetected(at=AT, artefact="x"),
    ev.RateLimitHit(at=AT, caller_email="x"),
    ev.OAuthClientRegistered(at=AT, client_id="c", client_name="n", kind="dcr", redirect_uris=("https://example.com/cb",)),
    ev.AuthorizationGranted(at=AT, grant_id="g", client_id="c", scopes=(), resource="https://example.com/mcp"),
    ev.TokenIssued(at=AT, grant_id="g", client_id="c", access_expires_at=AT + timedelta(hours=1)),
    ev.TokenRefreshed(at=AT, grant_id="g", client_id="c", access_expires_at=AT + timedelta(hours=1)),
    ev.TokenReuseDetected(at=AT, grant_id="g", client_id="c", token_kind="refresh_token"),
    ev.LoginFailed(at=AT, client_id="c", reason="invalid_code"),
    ev.LoginLockedOut(at=AT, scope="global", client_id=None, locked_until=AT + timedelta(minutes=1), level=1),
    ev.SessionRevoked(at=AT, grant_id="g", client_id="c", count=1, reason="cli"),
    ev.GrantsRevoked(at=AT, reason="idle", count=2),
    ev.LegacyCleaned(at=AT, kind="local_path", ref="/home/csb/.local/state/csb/vault"),
    ev.SetupStepCompleted(at=AT, step="config", changed=True, duration_ms=12),
    ev.SetupStepFailed(at=AT, step="daemon", code="setup_blocked", message="daemon did not come up"),
]


def test_samples_cover_all_events():
    assert {type(s) for s in SAMPLES} == set(ev.ALL_EVENTS)


@pytest.mark.parametrize("event", SAMPLES, ids=lambda e: type(e).__name__)
async def test_every_event_is_audited_exactly_once(tmp_path, event):
    w = make_world(tmp_path)
    await w.bus.publish(event)
    assert w.audited() == [type(event).__name__]
    assert w.audit.records[0].payload["at"] == AT.isoformat()


async def test_write_ahead_audit_failure_raises_but_other_events_do_not(tmp_path):
    w = make_world(tmp_path, audit_fail=True)
    for e in (SAMPLES[0], SAMPLES[4], SAMPLES[7]):
        with pytest.raises(CsbError):
            await w.bus.publish(e)
    await w.bus.publish(SAMPLES[2])  # isolated: logged only
    assert w.inner.errors  # subscriber failure recorded, not propagated


async def test_write_ahead_audited_before_subscribers_run(tmp_path):
    w = make_world(tmp_path)
    order = []

    async def sub(e):
        order.append(len(w.audit.records))

    w.inner.subscribe(ev.CommandStarted, sub)
    await w.bus.publish(SAMPLES[7])
    assert order == [1]


async def test_no_notifier_remains(tmp_path):
    import csb.application as a
    assert not hasattr(a, "NotifySubscriber") and not hasattr(a.subscribers, "NotifySubscriber")


async def test_legacy_and_grants_events_carry_no_secret_material(tmp_path):
    w = make_world(tmp_path)
    await w.bus.publish(ev.GrantsRevoked(at=AT, reason="off", count=1))
    await w.bus.publish(ev.LegacyCleaned(at=AT, kind="totp_seed", ref="totp.secret"))
    assert [r.payload.get("reason") or r.payload.get("kind") for r in w.audit.records] == ["off", "totp_seed"]


async def test_metrics_and_status_cache(tmp_path):
    w = make_world(tmp_path)
    await w.bus.publish(SAMPLES[0])
    await w.bus.publish(SAMPLES[13])
    await w.bus.publish(SAMPLES[15])
    assert w.metrics.counts["CommandRequested"] == 1 and w.metrics.counts["AccessDenied"] == 1
    assert w.cache.last_call["type"] == "CommandRequested"
    await w.bus.publish(SAMPLES[12])
    assert w.cache.last_change["type"] == "PanicTriggered"
