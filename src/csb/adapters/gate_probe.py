"""Doctor callable (DoctorEnv.extra): per-alias gate version, ticket-key presence and clock skew via `csb-gate v2 ping`.
Executes nothing on the target; returns (name, "ok"|"warn"|"fail", detail) tuples."""
from __future__ import annotations

import re
import time
from collections.abc import Awaitable, Callable, Iterable, Sequence

from csb.errors import CsbError
from csb.ports import Clock, SshExecutor

DoctorCheck = tuple[str, str, str]
_PONG = re.compile(r"^csb-gate ok (\d+)(?: (\d+) (yes|no))?$")


def classify_skew(offset_s: float, skew_s: int) -> str:
    """|offset| <= skew/2 ok, <= skew warn, else fail (tickets would be refused)."""
    a = abs(offset_s)
    return "ok" if a <= skew_s / 2 else "warn" if a <= skew_s else "fail"


def build_gate_probe(ssh: SshExecutor, aliases: Callable[[], Iterable[str]], clock: Clock, skew_s: int,
                     monotonic: Callable[[], float] = time.monotonic) -> Callable[[], Awaitable[Sequence[DoctorCheck]]]:
    async def _one(alias: str) -> list[DoctorCheck]:
        t0 = monotonic()
        try:
            res = await ssh.probe(alias)
        except CsbError as e:
            return [(f"gate_version:{alias}", "fail", f"probe failed: {e.code}")]
        rtt = monotonic() - t0
        m = _PONG.match(res.stdout.strip())
        if res.exit_status != 0 or m is None:
            return [(f"gate_version:{alias}", "fail", "no valid csb-gate answer (run: csb target install %s)" % alias)]
        if m.group(1) != "2" or m.group(2) is None:
            return [(f"gate_version:{alias}", "fail", f"gate version {m.group(1)} != 2 (run: csb target install {alias})")]
        out: list[DoctorCheck] = [(f"gate_version:{alias}", "ok", "2")]
        out.append((f"gate_key:{alias}", "ok" if m.group(3) == "yes" else "fail",
                    "ticket key present" if m.group(3) == "yes" else f"no ticket key on target (run: csb target install {alias})"))
        offset = int(m.group(2)) - (clock.now().timestamp() - rtt / 2)  # reply was stamped ~half a round trip before now
        st = classify_skew(offset, skew_s)
        out.append((f"gate_skew:{alias}", st, f"offset {offset:+.1f}s (limit {skew_s}s)"
                    + ("" if st == "ok" else "; tickets will be refused beyond the limit: fix NTP on target/WSL")))
        return out

    async def run() -> Sequence[DoctorCheck]:
        res: list[DoctorCheck] = []
        for a in sorted(aliases()):
            res.extend(await _one(a))
        return res

    return run
