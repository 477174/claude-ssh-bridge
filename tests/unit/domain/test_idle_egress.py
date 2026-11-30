import pytest

from csb.domain.egress import egress_allowed
from csb.domain.idle import idle_expired


def test_idle_disabled_when_zero():
    assert not idle_expired(0.0, 10**9, 0)


def test_idle_threshold():
    assert not idle_expired(0.0, 119 * 60, 120)
    assert idle_expired(0.0, 120 * 60, 120)


def test_pending_approval_prevents_off():
    assert not idle_expired(0.0, 10**6, 1, pending_approvals=1)


@pytest.mark.parametrize("ip,cidrs,any_,ok", [
    ("198.51.100.7", ["198.51.100.7/32"], False, True),
    ("198.51.100.8", ["198.51.100.7/32"], False, False),
    ("198.51.100.8", ["198.51.100.0/24"], False, True),
    ("203.0.113.1", [], False, False),
    ("203.0.113.1", [], True, True),
    ("2001:db8::1", ["2001:db8::/32"], False, True),
    ("not-an-ip", ["198.51.100.0/24"], False, False),
    ("198.51.100.1", ["garbage"], False, False),
])
def test_egress(ip, cidrs, any_, ok):
    assert egress_allowed(ip, cidrs, any_) is ok
