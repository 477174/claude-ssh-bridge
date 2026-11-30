from datetime import UTC, datetime, timedelta

import pytest

from csb.domain import token_lifecycle as tl
from csb.ports import Grant, TokenRecord

N = datetime(2026, 1, 1, tzinfo=UTC)
R = "https://h.example.com/mcp"


def grant(**k):
    d = dict(grant_id="g", client_id="c", subject="owner", scopes=("csb",), resource=R, created_at=N - timedelta(days=1), expires_at=N + timedelta(days=1))
    return Grant(**{**d, **k})


def tok(**k):
    d = dict(token_hash="h", kind="refresh", grant_id="g", expires_at=N + timedelta(hours=1))
    return TokenRecord(**{**d, **k})


def test_secret_and_hash():
    a, b = tl.new_secret(), tl.new_secret()
    assert a != b and len(a) >= 43
    assert tl.hash_secret("x") == "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881"


def test_grant_active():
    assert tl.grant_active(grant(), N)
    assert not tl.grant_active(grant(expires_at=N), N)  # boundary: now >= expiry
    assert not tl.grant_active(grant(revoked_at=N, revoke_reason="cli"), N)


G = 10
used = lambda ago: tok(status="used", used_at=N - timedelta(seconds=ago))  # noqa: E731
CASES = [
    ("none token", None, grant(), "unknown"),
    ("none grant", tok(), None, "unknown"),
    ("access token", tok(kind="access"), grant(), "unknown"),
    ("active", tok(), grant(), "ok"),
    ("token expired", tok(expires_at=N), grant(), "expired"),
    ("grant expired", tok(), grant(expires_at=N), "expired"),
    ("token revoked", tok(status="revoked"), grant(), "revoked"),
    ("grant revoked", tok(), grant(revoked_at=N, revoke_reason="cli"), "revoked"),
    ("grant revoked beats used", used(100), grant(revoked_at=N, revoke_reason="reuse"), "revoked"),
    ("used past grace", used(11), grant(), "reuse"),
    ("used in grace", used(5), grant(), "reuse_in_grace"),
    ("used at grace edge", used(10), grant(), "reuse_in_grace"),
    ("used without timestamp", tok(status="used"), grant(), "reuse"),
]


@pytest.mark.parametrize("name,t,g,out", CASES, ids=[c[0] for c in CASES])
def test_refresh_decision(name, t, g, out):
    assert tl.refresh_decision(t, g, N, G) == out


def test_zero_grace_is_strict():
    assert tl.refresh_decision(used(1), grant(), N, 0) == "reuse"
    assert tl.refresh_decision(tok(status="used", used_at=N), grant(), N, 0) == "reuse_in_grace"  # same instant: documented edge


A = lambda **k: tok(kind="access", **k)  # noqa: E731


def test_access_valid():
    assert tl.access_valid(A(), grant(), N, R)
    assert tl.access_valid(A(), grant(), N, R + "/")  # canonical equality
    assert not tl.access_valid(A(), grant(), N, "https://other.example.com/mcp")
    assert not tl.access_valid(A(expires_at=N), grant(), N, R)
    assert not tl.access_valid(A(status="revoked"), grant(), N, R)
    assert not tl.access_valid(A(), grant(revoked_at=N, revoke_reason="panic"), N, R)
    assert not tl.access_valid(A(), grant(expires_at=N), N, R)
    assert not tl.access_valid(tok(), grant(), N, R)  # refresh token is not an access token
