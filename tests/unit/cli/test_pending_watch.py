from __future__ import annotations

from csb.cli.cmd_approval import _watch, _watch_text

ITEM = {"approval_id": "abcdef123456", "alias": "web-1", "expires_at": "2030-01-01T00:00:00Z", "argv": ["rm", "-rf", "/tmp/x"]}


def test_watch_text_shows_exact_argv_and_commands():
    t = _watch_text([ITEM], 0)
    assert "['rm', '-rf', '/tmp/x']" in t and "csb approve abcdef12" in t and "csb deny abcdef12" in t


def test_watch_text_empty():
    assert "no pending" in _watch_text([], 0)


def test_watch_approves_selected_then_exits():
    calls = []

    class RT:
        async def run_op(self, app, op, arg):
            if op == "pending":
                return [ITEM]
            calls.append((op, arg))

    class St:
        rt = RT()
        def app(self): return None
        def run(self, c):
            import asyncio
            return asyncio.run(c)

    keys = iter(["a"])
    _watch(St(), key=lambda t: next(keys, ""), frames=2)
    assert calls == [("approve", {"id": "abcdef123456"})]
