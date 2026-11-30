from __future__ import annotations

from csb.adapters.audit_file import FileAuditSink
from csb.config.schema import PolicyCfg


async def test_t11_audit_tamper_detected(tmp_path):
    s = FileAuditSink(tmp_path / "a.jsonl")
    for i in range(4):
        await s.append("CommandRequested", {"i": i})
    p = tmp_path / "a.jsonl"
    p.write_text(p.read_text().replace('"i":2', '"i":7'))
    rep = await s.verify()
    assert not rep.ok and rep.first_bad_seq == 3


async def test_t11_secret_redacted(tmp_path):
    s = FileAuditSink(tmp_path / "a.jsonl", redact_patterns=PolicyCfg().redact_patterns)
    await s.append("CommandRequested", {"argv": ["sh", "-c", "export API_KEY=sk-live-12345"]})
    key = "-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----"
    await s.append("CommandCompleted", {"stdout": key})
    raw = (tmp_path / "a.jsonl").read_text()
    assert "sk-live-12345" not in raw and "MIIabc" not in raw
    assert (await s.verify()).ok
