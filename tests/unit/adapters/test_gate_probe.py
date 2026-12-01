"""WP-A: doctor callable for gate version / key / clock skew."""
from __future__ import annotations

import pytest

from csb.adapters.gate_probe import build_gate_probe, classify_skew
from csb.errors import SshError
from csb.ports import SshResult
from tests.fakes.ports import FakeClock


class Ssh:
    def __init__(self, out="", rc=0, exc=None):
        self.out, self.rc, self.exc = out, rc, exc

    async def probe(self, alias):
        if self.exc:
            raise self.exc
        return SshResult(self.rc, self.out, "", False, 1)


def run(ssh, skew=5):
    clock = FakeClock()
    return build_gate_probe(ssh, lambda: ["web-1"], clock, skew, monotonic=lambda: 0.0), clock


@pytest.mark.parametrize("off,exp", [(0, "ok"), (2.5, "ok"), (3, "warn"), (5, "warn"), (-5.5, "fail")])
def test_classify(off, exp):
    assert classify_skew(off, 5) == exp


async def test_ok_and_skew():
    clock = FakeClock()
    ep = int(clock.now().timestamp())
    probe = build_gate_probe(Ssh(f"csb-gate ok 2 {ep} yes\n"), lambda: ["web-1"], clock, 5, monotonic=lambda: 0.0)
    assert {n: s for n, s, _ in await probe()} == {"gate_version:web-1": "ok", "gate_key:web-1": "ok", "gate_skew:web-1": "ok"}
    probe = build_gate_probe(Ssh(f"csb-gate ok 2 {ep + 9} no\n"), lambda: ["web-1"], clock, 5, monotonic=lambda: 0.0)
    got = {n: s for n, s, _ in await probe()}
    assert got["gate_key:web-1"] == "fail" and got["gate_skew:web-1"] == "fail"


@pytest.mark.parametrize("ssh", [Ssh("csb-gate ok 1\n"), Ssh("garbage"), Ssh("csb-gate ok 2 1 yes", rc=126), Ssh(exc=SshError("x"))])
async def test_h1_old_or_broken_gate_fails(ssh):
    probe, _ = run(ssh)
    res = await probe()
    assert len(res) == 1 and res[0][0] == "gate_version:web-1" and res[0][1] == "fail"
