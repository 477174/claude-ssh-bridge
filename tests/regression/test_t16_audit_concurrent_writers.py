from __future__ import annotations

import asyncio
import multiprocessing as mp
import stat

from csb.adapters.audit_file import FileAuditSink


def _worker(path: str, n: int) -> None:
    s = FileAuditSink(path)
    for i in range(n):
        asyncio.run(s.append("W", {"i": i}))


async def test_t16_two_sinks_interleaved_stay_linear(tmp_path):
    p = tmp_path / "a.jsonl"
    a, b = FileAuditSink(p), FileAuditSink(p)
    for i in range(6):
        await (a if i % 2 else b).append("E", {"i": i})
    rep = await a.verify()
    assert rep.ok and rep.records == 6
    assert stat.S_IMODE((tmp_path / "a.jsonl.lock").stat().st_mode) == 0o600


def test_t16_multiprocess_appends_stay_linear(tmp_path):
    p = tmp_path / "a.jsonl"
    ps = [mp.get_context("spawn").Process(target=_worker, args=(str(p), 15)) for _ in range(4)]
    for q in ps:
        q.start()
    for q in ps:
        q.join(60)
        assert q.exitcode == 0
    rep = asyncio.run(FileAuditSink(p).verify())
    assert rep.ok and rep.records == 60


async def test_t16_archived_fork_reported_not_failing(tmp_path):
    p = tmp_path / "a.jsonl"
    s = FileAuditSink(p)
    for i in range(3):
        await s.append("E", {"i": i})
    forked = tmp_path / "a.jsonl.forked-X"
    lines = p.read_text().splitlines()
    forked.write_text("\n".join([*lines, lines[1]]) + "\n")
    p.unlink()
    s2 = FileAuditSink(p)
    await s2.append("Anchor", {})
    assert (await s2.verify()).ok
    assert s2.archived() == [("a.jsonl.forked-X", 2)]
