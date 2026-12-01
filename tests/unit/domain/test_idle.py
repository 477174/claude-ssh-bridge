
from csb.domain.idle import idle_expired

def test_idle_disabled_when_zero():
    assert not idle_expired(0.0, 10**9, 0)

def test_idle_threshold():
    assert not idle_expired(0.0, 119 * 60, 120)
    assert idle_expired(0.0, 120 * 60, 120)

def test_pending_approval_prevents_off():
    assert not idle_expired(0.0, 10**6, 1, pending_approvals=1)

@pytest.mark.parametrize("ip,cidrs,any_,ok", [
