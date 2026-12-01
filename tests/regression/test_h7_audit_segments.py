"""H7: segmented audit (never rename/truncate), chain across segments, segments report, client IP kept, new events consumed."""
from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta

from csb import events as ev
from csb.adapters.audit_file import FileAuditSink
from tests.unit.application.world import make_world

BIG = "x" * 600_000


def _sink(tmp_path):
    return FileAuditSink(tmp_path / "audit.jsonl", rotate_mb=1, max_arg_chars=700_000)


def _h(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


async def test_h7_audit_segments_rotate_no_rename(tmp_path):
    s = _sink(tmp_path)
    await s.append("E", {"b": BIG})
    await s.append("E", {"b": BIG})  # first segment now >1MiB
    first = tmp_path / "audit.jsonl"
    before, ino = _h(first), first.stat().st_ino
    for _ in range(3):
        await s.append("E", {"b": BIG})
    segs = sorted(p.name for p in tmp_path.glob("audit.jsonl*") if not p.name.endswith(".lock"))
    assert segs[0] == "audit.jsonl" and len(segs) >= 2 and segs[1].startswith("audit.jsonl.0")
    assert _h(first) == before and first.stat().st_ino == ino  # untouched, same inode
    assert all(len(p.read_text().splitlines()) >= 1 for p in tmp_path.glob("audit.jsonl*") if not p.name.endswith(".lock"))


async def test_h7_audit_chain_across_segments(tmp_path):
    s = _sink(tmp_path)
    for _ in range(6):
        await s.append("E", {"b": BIG})
    assert len(list(tmp_path.glob("audit.jsonl.0*"))) >= 1
    rep = await s.verify()
    assert rep.ok and rep.records == 6
    s2 = _sink(tmp_path)  # restart continues the chain in the active segment
    assert (await s2.append("E", {})).seq == 7 and (await s2.verify()).ok
    # tamper inside a sealed segment is detected
    seg = sorted(tmp_path.glob("audit.jsonl.0*"))[0]
    seg.write_text(seg.read_text().replace('"E"', '"F"', 1))
    assert not (await _sink(tmp_path).verify()).ok


async def test_h7_segments_report(tmp_path):
    s = _sink(tmp_path)
    for _ in range(4):
        await s.append("E", {"b": BIG})
    segs = s.segments()
    assert len(segs) >= 2 and [x["active"] for x in segs] == [False] * (len(segs) - 1) + [True]
    assert all(x["append_only"] in (True, False, None) for x in segs)
    assert segs[0]["path"].endswith("audit.jsonl")


async def test_h7_recent_filters_type_and_time_across_segments(tmp_path):
    s = _sink(tmp_path)
    await s.append("Keep", {"remote_addr": "203.0.113.5", "b": BIG})
    await s.append("Skip", {"b": BIG})
    await s.append("Keep", {"remote_addr": "198.51.100.2", "b": BIG})
    since = datetime.now(UTC) - timedelta(hours=1)
    got = s.recent(["Keep"], since)
    assert [r.payload["remote_addr"] for r in got] == ["203.0.113.5", "198.51.100.2"]  # client IP persisted, oldest first
    assert s.recent(["Keep"], datetime.now(UTC) + timedelta(hours=1)) == []


async def test_h1_audit_ticket_events_consumed(tmp_path):
    w = make_world(tmp_path)
    t0 = w.clock.now()
    await w.bus.publish(ev.TicketIssued(at=t0, alias="web-1", nonce="n" * 32, expires_at=t0, approval_id="a1"))
    await w.bus.publish(ev.TicketKeyRotated(at=t0, alias=None, action="destroyed", actor="panic"))
    await w.bus.publish(ev.InlineApprovalIgnored(at=t0, approval_id="a1", alias="web-1", channel="elicitation"))
    await w.bus.publish(ev.BridgeUnlocked(at=t0))
    await w.bus.publish(ev.BridgeLocked(at=t0, reason="idle"))
    await w.bus.publish(ev.UnlockFailed(at=t0, attempt=3, locked_until=None, peer_uid=1000))
    assert w.audited() == ["TicketIssued", "TicketKeyRotated", "InlineApprovalIgnored", "BridgeUnlocked", "BridgeLocked", "UnlockFailed"]
