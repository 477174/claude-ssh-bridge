from __future__ import annotations

import json
import stat

import pytest

from csb.adapters.audit_file import FileAuditSink
from csb.domain.audit_chain import GENESIS

PATS = (r"(?i)(password|token)\s*[=:]\s*\S+",)


def _sink(tmp_path, **kw):
    return FileAuditSink(tmp_path / "audit.jsonl", redact_patterns=PATS, **kw)


async def test_append_chain_and_verify(tmp_path):
    s = _sink(tmp_path)
    a = await s.append("A", {"x": 1})
    b = await s.append("B", {"y": [1, 2]})
    assert a.prev_hash == GENESIS and b.prev_hash == a.hash and b.seq == a.seq + 1
    rep = await s.verify()
    assert rep.ok and rep.records == 2 and rep.first_bad_seq is None
    assert [r.hash for r in s.tail(1)] == [b.hash]


async def test_perms_0600(tmp_path):
    s = _sink(tmp_path)
    await s.append("A", {})
    assert stat.S_IMODE((tmp_path / "audit.jsonl").stat().st_mode) == 0o600


async def test_resume_head_after_restart(tmp_path):
    a = await _sink(tmp_path).append("A", {})
    b = await _sink(tmp_path).append("B", {})
    assert b.prev_hash == a.hash and (await _sink(tmp_path).verify()).ok


async def test_tamper_detected(tmp_path):
    s = _sink(tmp_path)
    for i in range(3):
        await s.append("E", {"i": i})
    p = tmp_path / "audit.jsonl"
    lines = p.read_text().splitlines()
    d = json.loads(lines[1])
    d["payload"]["i"] = 99
    lines[1] = json.dumps(d)
    p.write_text("\n".join(lines) + "\n")
    rep = await s.verify()
    assert not rep.ok and rep.first_bad_seq == 2


async def test_deleted_record_detected(tmp_path):
    s = _sink(tmp_path)
    for i in range(3):
        await s.append("E", {"i": i})
    p = tmp_path / "audit.jsonl"
    lines = p.read_text().splitlines()
    p.write_text("\n".join([lines[0], lines[2]]) + "\n")
    assert not (await s.verify()).ok


async def test_garbage_line_detected(tmp_path):
    s = _sink(tmp_path)
    await s.append("E", {})
    with open(tmp_path / "audit.jsonl", "a") as f:
        f.write("not json\n")
    assert not (await s.verify()).ok


async def test_redaction_nested(tmp_path):
    s = _sink(tmp_path)
    r = await s.append("E", {"argv": ["curl", "password=hunter2"], "n": {"o": "token: abc123"}})
    raw = (tmp_path / "audit.jsonl").read_text()
    assert "hunter2" not in raw and "abc123" not in raw
    assert "hunter2" not in json.dumps(r.payload)
    assert (await s.verify()).ok


async def test_rotation_keeps_chain(tmp_path):
    s = _sink(tmp_path, rotate_mb=1, max_arg_chars=700_000)
    big = "x" * 600_000
    for _ in range(5):
        await s.append("E", {"b": big})
    assert len(list(tmp_path.glob("audit.jsonl.*"))) >= 1
    rep = await s.verify()
    assert rep.ok and rep.records == 5
    assert (await _sink(tmp_path, rotate_mb=1, max_arg_chars=700_000).append("E", {})).seq == 6
