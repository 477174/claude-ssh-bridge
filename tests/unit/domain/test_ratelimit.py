import pytest

from csb.domain.ratelimit import TokenBucket


def test_burst_then_block():
    b = TokenBucket(3, 0.0)
    assert [b.allow(0.0) for _ in range(4)] == [True, True, True, False]


def test_refill_over_time():
    b = TokenBucket(60, 0.0)
    for _ in range(60):
        assert b.allow(0.0)
    assert not b.allow(0.0)
    assert b.allow(1.0)
    assert not b.allow(1.0)


def test_capped_at_capacity():
    b = TokenBucket(2, 0.0)
    assert b.allow(1000.0) and b.allow(1000.0) and not b.allow(1000.0)


def test_clock_going_backwards_does_not_mint_tokens():
    b = TokenBucket(1, 100.0)
    assert b.allow(100.0)
    assert not b.allow(50.0)


def test_invalid_rate():
    with pytest.raises(ValueError):
        TokenBucket(0, 0.0)
