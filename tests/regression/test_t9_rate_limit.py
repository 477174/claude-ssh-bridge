"""T9: flood / fatigue protection."""
import pytest

from csb import events as ev
from csb.errors import RateLimitedError
from tests.unit.application.world import CALLER, make_cfg, make_world


async def test_t9_rate_limit(tmp_path):
    w = make_world(tmp_path, cfg=make_cfg(rate=3))
    for _ in range(3):
        await w.execute.execute(tool="ssh_read", alias="web-1", argv=("ls",), reason=None, caller=CALLER)
    with pytest.raises(RateLimitedError):
        await w.execute.execute(tool="ssh_read", alias="web-1", argv=("ls",), reason=None, caller=CALLER)
    assert len(w.ssh.calls) == 3 and w.events(ev.RateLimitHit) and "RateLimitHit" in w.audited()
    w.clock.advance(60)  # bucket refills
    await w.execute.execute(tool="ssh_read", alias="web-1", argv=("ls",), reason=None, caller=CALLER)


async def test_t9_pending_approval_cap(tmp_path):
    w = make_world(tmp_path, cfg=make_cfg(mode="all"), wait_s=0.01)
    for _ in range(5):
        await w.execute.execute(tool="ssh_exec", alias="web-1", argv=("echo", "x"), reason=None, caller=CALLER)
    with pytest.raises(RateLimitedError):
        await w.execute.execute(tool="ssh_exec", alias="web-1", argv=("echo", "x"), reason=None, caller=CALLER)
