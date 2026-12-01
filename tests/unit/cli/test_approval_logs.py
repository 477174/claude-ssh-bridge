from __future__ import annotations

from tests.unit.cli.conftest import FakeRuntime

P1 = {"approval_id": "abcdef123456", "request_id": "r1", "alias": "web-1", "argv": ["rm", "x"], "expires_at": "2030-01-01T00:00:00+00:00"}


def test_pending_requires_daemon(cli, svc):
    svc.daemon = False
    code, out = cli.js("pending")
    assert code == 1 and "server not running" in out["error"]["message"]


def test_pending_lists_alias_and_argv(cli, svc):
    svc.set_daemon()
    svc.pending = [P1]
    r = cli("pending")
    assert r.exit_code == 0 and "web-1" in r.stdout and "command: rm x" in r.stdout and "argv[1]: x" in r.stdout  # v2 UI: exact argv rows
    assert cli.js("pending")[1]["data"][0]["approval_id"] == "abcdef123456"


def test_approve_prefix_shows_argv_and_confirms(cli, svc):
    svc.set_daemon()
    svc.pending = [P1]
    r = cli("approve", "abcdef", input="y\n")
    assert r.exit_code == 0 and "command: rm x" in r.stdout and "argv[1]: x" in r.stdout  # v2 UI: exact argv rows
    assert svc.control_calls[-1] == ("approve", {"id": "abcdef123456"})


def test_approve_declined_and_yes(cli, svc):
    svc.set_daemon()
    svc.pending = [P1]
    assert cli("approve", "abcdef", input="n\n").exit_code == 130
    assert all(c[0] != "approve" for c in svc.control_calls)
    assert cli("deny", "abcdef", "--yes").exit_code == 0 and svc.control_calls[-1][0] == "deny"


def test_short_prefix_rejected(cli, svc):
    svc.set_daemon()
    svc.pending = [P1]
    code, _out = cli.js("approve", "abcde", "--yes")
    assert code == 2


def test_unknown_or_ambiguous_prefix_exit_15(cli, svc):
    svc.set_daemon()
    svc.pending = [P1, {**P1, "approval_id": "abcdef999999"}]
    assert cli.js("approve", "abcdef", "--yes")[0] == 15
    assert cli.js("approve", "zzzzzz", "--yes")[0] == 15


def test_approve_without_daemon(cli, svc):
    svc.daemon = False
    assert cli.js("approve", "abcdef", "--yes")[0] == 1


async def _fill(svc: FakeRuntime) -> None:
    for t in ("CommandRequested", "CommandCompleted", "BridgeEnabled"):
        await svc._audit.append(t, {"k": 1})


def test_logs_tail_filter_type(cli, svc):
    import asyncio
    asyncio.run(_fill(svc))
    code, out = cli.js("logs", "-n", "2")
    assert code == 0 and [r["event_type"] for r in out["data"]] == ["CommandCompleted", "BridgeEnabled"]
    code, out = cli.js("logs", "--type", "BridgeEnabled")
    assert [r["event_type"] for r in out["data"]] == ["BridgeEnabled"]
    r = cli("logs")
    assert "CommandRequested" in r.stdout


def test_logs_since(cli, svc):
    import asyncio
    asyncio.run(_fill(svc))
    assert cli.js("logs", "--since", "1h")[1]["data"]  # fake clock (2030) is after now-1h
    assert cli.js("logs", "--since", "2031-01-01T00:00:00")[1]["data"] == []
    assert cli.js("logs", "--since", "2000-01-01T00:00:00")[1]["data"]
    assert cli.js("logs", "--since", "garbage")[0] == 2


def test_logs_follow_stops_on_interrupt(cli, svc, monkeypatch):
    import asyncio

    import csb.cli.cmd_approval as m
    asyncio.run(_fill(svc))
    n = {"i": 0}

    def boom(_: float) -> None:
        n["i"] += 1
        raise KeyboardInterrupt
    monkeypatch.setattr(m.time, "sleep", boom)
    r = cli("logs", "--follow")
    assert r.exit_code == 0 and n["i"] == 1


def test_audit_verify_ok_and_tampered(cli, svc):
    import asyncio
    asyncio.run(_fill(svc))
    assert cli.js("audit", "verify")[1]["data"]["records"] == 3
    svc._audit.tamper()
    code, out = cli.js("audit", "verify")
    assert code == 50 and out["error"]["code"] == "audit_tampered"
