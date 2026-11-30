from datetime import datetime, timedelta, timezone

import pytest

from csb.domain import approval as ap
from csb.domain.hashing import request_hash
from csb.errors import ApprovalDeniedError, ApprovalExpiredError, ApprovalReplayError

T0 = datetime(2025, 1, 1, tzinfo=timezone.utc)
IN = T0 + timedelta(seconds=10)
OUT = T0 + timedelta(seconds=120)


def mk() -> ap.Approval:
    return ap.new_approval("id1", "r1", "prod-db", ["rm", "x"], T0, 120)


H = request_hash("prod-db", ["rm", "x"], "r1")


def test_new():
    a = mk()
    assert a.state == "PENDING" and a.request_hash == H
    assert a.expires_at == T0 + timedelta(seconds=120) and a.argv == ("rm", "x")


def test_happy_path():
    a = ap.consume(ap.grant(mk(), "me", "cli", IN), H, IN)
    assert a.state == "CONSUMED" and a.decided_by == "me" and a.channel == "cli"


def test_deny():
    a = ap.deny(mk(), "me", "ntfy", IN)
    assert a.state == "DENIED"
    with pytest.raises(ApprovalDeniedError):
        ap.consume(a, H, IN)


def test_first_decision_wins():
    g = ap.grant(mk(), "me", "cli", IN)
    with pytest.raises(ApprovalReplayError):
        ap.deny(g, "x", "ntfy", IN)
    with pytest.raises(ApprovalReplayError):
        ap.grant(g, "x", "ntfy", IN)
    d = ap.deny(mk(), "me", "cli", IN)
    with pytest.raises(ApprovalReplayError):
        ap.grant(d, "x", "ntfy", IN)


def test_replay_consume():
    c = ap.consume(ap.grant(mk(), "me", "cli", IN), H, IN)
    with pytest.raises(ApprovalReplayError):
        ap.consume(c, H, IN)


def test_consume_pending_refused():
    with pytest.raises(ApprovalDeniedError):
        ap.consume(mk(), H, IN)


def test_hash_mismatch():
    g = ap.grant(mk(), "me", "cli", IN)
    with pytest.raises(ApprovalDeniedError):
        ap.consume(g, request_hash("prod-db", ["rm", "y"], "r1"), IN)


def test_grant_after_ttl_refused():
    with pytest.raises(ApprovalExpiredError):
        ap.grant(mk(), "me", "cli", OUT)


def test_consume_after_ttl_refused():
    g = ap.grant(mk(), "me", "cli", IN)
    with pytest.raises(ApprovalExpiredError):
        ap.consume(g, H, OUT)


def test_expire_transitions():
    assert ap.expire(mk(), OUT).state == "EXPIRED"
    assert ap.expire(ap.grant(mk(), "m", "c", IN), OUT).state == "EXPIRED"
    assert ap.expire(mk(), IN).state == "PENDING"
    d = ap.deny(mk(), "m", "c", IN)
    assert ap.expire(d, OUT).state == "DENIED"
    c = ap.consume(ap.grant(mk(), "m", "c", IN), H, IN)
    assert ap.expire(c, OUT).state == "CONSUMED"


def test_expired_cannot_be_decided_or_consumed():
    e = ap.expire(mk(), OUT)
    with pytest.raises(ApprovalExpiredError):
        ap.grant(e, "m", "c", IN)
    with pytest.raises(ApprovalExpiredError):
        ap.consume(e, H, IN)
