import pytest

from csb.errors import BridgeDisabledError
from tests.unit.application.world import CALLER, make_world


async def test_list_aliases_names_host_and_patterns(tmp_path):
    w = make_world(tmp_path)
    out = await w.facade.list_aliases(caller=CALLER)
    assert [a["alias"] for a in out] == ["bad-egress", "open-1", "web-1"]
    assert out[0]["host"] == "web.example.com" and "uptime" in out[0]["read_patterns"]


async def test_list_refused_when_disabled_but_status_answers(tmp_path):
    w = make_world(tmp_path, enabled=False)
    with pytest.raises(BridgeDisabledError):
        await w.facade.list_aliases(caller=CALLER)
    s = await w.facade.status(caller=CALLER)
    assert s["enabled"] is False and s["pending"] == 0


async def test_status_report_contents(tmp_path):
    w = make_world(tmp_path)
    await w.facade.execute(tool="ssh_read", alias="open-1", argv=("ls",), reason=None, caller=CALLER)
    r = (await w.status.get()).as_dict()
    assert r["enabled"] and r["last_call"]["type"] == "CommandCompleted" and r["tunnel"]["provider"] == "fake"
    assert r["metrics"]["CommandStarted"] == 1


async def test_facade_poll_requires_serving(tmp_path):
    w = make_world(tmp_path, enabled=False)
    with pytest.raises(BridgeDisabledError):
        await w.facade.poll(approval_id="x", caller=CALLER)
