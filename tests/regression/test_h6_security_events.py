"""H6: status SECURITY block + doctor security_events check."""
from __future__ import annotations

from csb.application import Status
from csb.application.doctor import run_doctor
from tests.fakes.ports import FakeAuditSink
from tests.unit.application.world import make_world
from tests.unit.cli.test_doctor import _by, _env


class AuditWithRecent(FakeAuditSink):
    def recent(self, event_types, since):
        return [r for r in self.records if r.event_type in set(event_types) and r.ts >= since]

    def segments(self):
        return [{"path": "audit.jsonl", "append_only": True, "active": True}]


def _status(w, audit):
    return Status(state=w.state, cache=w.cache, metrics=w.metrics, pending=lambda: 0, audit=audit,
                  idle=w.idle, clock=w.clock, window_h=24)


async def test_h6_status_security_block(tmp_path):
    w = make_world(tmp_path)
    a = AuditWithRecent(w.clock)
    await a.append("AccessDenied", {"reason_code": "invalid_token", "remote_addr": "203.0.113.9"})
    await a.append("TokenReuseDetected", {"client_id": "c1", "remote_addr": "203.0.113.9"})
    await a.append("SessionRevoked", {"reason": "cli", "client_id": None})  # not reuse => excluded
    await a.append("SessionRevoked", {"reason": "reuse", "client_id": "c1"})
    w.clock.advance(3600 * 48)
    await a.append("LoginLockedOut", {"client_id": "c2", "remote_addr": "198.51.100.1"})  # new, in window
    r = (await _status(w, a).get()).as_dict()
    sec = r["security"]
    assert sec["counts"] == {"LoginLockedOut": 1}  # older ones fell out of the 24h window
    assert "pending_consents" not in sec and sec["alert"] is True
    assert sec["last"][-1]["remote_addr"] == "198.51.100.1" and sec["last"][-1]["client"] == "c2"
    assert r["idle"]["limit_min"] == 1 and "vault" not in r


async def test_h6_status_counts_reuse_and_access_denied(tmp_path):
    w = make_world(tmp_path)
    a = AuditWithRecent(w.clock)
    for t, p in (("AccessDenied", {}), ("AccessDenied", {}), ("SessionRevoked", {"reason": "reuse"}), ("SessionRevoked", {"reason": "off"})):
        await a.append(t, p)
    r = (await _status(w, a).get()).as_dict()
    assert r["security"]["counts"] == {"AccessDenied": 2, "SessionRevoked": 1}


async def test_h6_status_quiet_not_alert(tmp_path):
    w = make_world(tmp_path)
    r = (await _status(w, AuditWithRecent(w.clock)).get()).as_dict()
    assert r["security"]["alert"] is False


async def test_h6_doctor_security_events(tmp_path):
    w = make_world(tmp_path)
    now = w.clock.now

    async def check(**kw):
        return _by(await run_doctor(_env(tmp_path, now=now, **kw)))["security_events"]

    a = AuditWithRecent(w.clock)
    assert (await check(audit=a)).status == "PASS"
    for t in ("LoginLockedOut", "OAuthClientRegistered"):
        b = AuditWithRecent(w.clock)
        await b.append(t, {})
        assert (await check(audit=b)).status == "WARN", t
    await a.append("TokenReuseDetected", {})
    assert (await check(audit=a)).status == "FAIL"
    c = AuditWithRecent(w.clock)
    await c.append("LoginLockedOut", {})
    c.tamper()
    assert (await check(audit=c)).status == "FAIL"  # chain break


async def test_h6_doctor_window_and_extra_and_segments(tmp_path):
    w = make_world(tmp_path)
    a = AuditWithRecent(w.clock)
    await a.append("LoginLockedOut", {})
    w.clock.advance(3600 * 25)

    async def probe():
        return [("tunnel_credential", "fail", "stray copy"), ("tunnel_version", "ok", "2026.11.2")]

    async def boom():
        raise RuntimeError("x")

    by = _by(await run_doctor(_env(tmp_path, audit=a, now=w.clock.now, extra=(probe, boom))))
    assert by["security_events"].status == "PASS"
    assert by["tunnel_credential"].status == "FAIL" and by["tunnel_version"].status == "PASS"
    assert by["extra"].status == "FAIL"
    assert by["audit.append_only"].status == "PASS"
    a.segments = lambda: [{"path": "p", "append_only": False, "active": True}]
    assert _by(await run_doctor(_env(tmp_path, audit=a)))["audit.append_only"].status == "WARN"
    a.segments = lambda: [{"path": "p", "append_only": None, "active": True}]
    assert _by(await run_doctor(_env(tmp_path, audit=a)))["audit.append_only"].status == "WARN"
