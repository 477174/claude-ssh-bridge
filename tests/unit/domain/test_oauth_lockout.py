from datetime import UTC, datetime, timedelta

from hypothesis import given
from hypothesis import strategies as st

from csb.domain import lockout
from csb.ports import LockoutState

T0 = datetime(2026, 1, 1, tzinfo=UTC)
KW = {"max_failures": 3, "window_s": 100, "base_s": 60, "max_s": 600}


def s(**k): return LockoutState(key="global", **k)


def fail(st_, t): return lockout.register_failure(st_, T0 + timedelta(seconds=t), **KW)


def test_locks_at_cap_then_doubles_and_caps():
    st_ = s()
    for t in (0, 1):
        st_, nl = fail(st_, t); assert not nl and lockout.retry_after(st_, T0 + timedelta(seconds=t)) is None
    st_, nl = fail(st_, 2)
    assert nl and st_.level == 1 and st_.failures == ()
    assert lockout.retry_after(st_, T0 + timedelta(seconds=2)) == 60
    assert lockout.retry_after(st_, T0 + timedelta(seconds=62)) is None
    t = 62
    for expect in (120, 240, 480, 600, 600):
        for i in range(3):
            st_, nl = fail(st_, t + i)
        assert nl and (st_.locked_until - (T0 + timedelta(seconds=t + 2))).total_seconds() == expect
        t += 2 + expect


def test_failures_outside_window_dropped():
    st_, _ = fail(s(), 0)
    st_, _ = fail(st_, 60)
    st_, nl = fail(st_, 150)  # t=0 expired (age 150 > window 100); age exactly == window is also outside
    assert not nl and len(st_.failures) == 2


def test_level_decays_after_max_s_quiet():
    st_ = s()
    for i in range(3): st_, _ = fail(st_, i)
    assert st_.level == 1
    st_, nl = fail(st_, 2 + 60 + 600)
    assert st_.level == 0 and not nl


def test_success_resets():
    st_ = s()
    for i in range(3): st_, _ = fail(st_, i)
    r = lockout.register_success(st_)
    assert (r.level, r.failures, r.locked_until) == (0, (), None) and r.key == "global"


def test_retry_after_rounds_up():
    st_ = s(locked_until=T0 + timedelta(milliseconds=1500))
    assert lockout.retry_after(st_, T0) == 2


@given(st.lists(st.integers(0, 5000), min_size=1, max_size=60))
def test_properties(times):
    st_ = s()
    for t in sorted(times):
        now = T0 + timedelta(seconds=t)
        st_, _ = lockout.register_failure(st_, now, **KW)
        assert len(st_.failures) < KW["max_failures"]
        assert all(f > now - timedelta(seconds=KW["window_s"]) for f in st_.failures)
        if st_.locked_until:
            assert (st_.locked_until - now).total_seconds() <= KW["max_s"]
