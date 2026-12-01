import pytest

from csb.errors import BridgeDisabledError
from tests.unit.application.world import CALLER, make_cfg, make_world


async def test_list_aliases_names_patterns_and_mode_no_host_details(tmp_path):
    w = make_world(tmp_path)
    out = await w.facade.list_aliases(caller=CALLER)
    assert [a["alias"] for a in out] == ["prod-db", "web-1"]
    assert "hostname" in out[0]["read_patterns"] and "uptime" in out[0]["read_patterns"] and out[0]["approval"] == "none"
    assert "host" not in out[0] and "read_without_approval" not in out[0]
    assert (await make_world(tmp_path, cfg=make_cfg(mode="writes")).facade.list_aliases(caller=CALLER))[0]["approval"] == "writes"


async def test_list_refused_when_disabled_but_status_answers(tmp_path):
    w = make_world(tmp_path, enabled=False)
    with pytest.raises(BridgeDisabledError):
        await w.facade.list_aliases(caller=CALLER)
    s = await w.facade.status(caller=CALLER)
    assert s["enabled"] is False and s["pending"] == 0 and "vault" not in s


async def test_status_report_contents_including_executor(tmp_path):
    w = make_world(tmp_path)
    await w.facade.execute(tool="ssh_read", alias="web-1", argv=("ls",), reason=None, caller=CALLER)
    r = (await w.status.get()).as_dict()
    assert r["enabled"] and r["last_call"]["type"] == "CommandCompleted" and r["tunnel"]["provider"] == "fake"
    assert r["metrics"]["CommandStarted"] == 1
    assert r["executor"]["on"] is True and r["executor"]["aliases"] == ["web-1", "prod-db"]
    assert "key_revoked" not in r and "vault" not in r


async def test_status_executor_unreachable_is_reported_not_raised(tmp_path):
    w = make_world(tmp_path)
    w.ssh.down = True
    assert (await w.status.get()).as_dict()["executor"] == {"error": "executor_unavailable"}


async def test_facade_poll_requires_serving(tmp_path):
    w = make_world(tmp_path, enabled=False)
    with pytest.raises(BridgeDisabledError):
        await w.facade.poll(approval_id="x", caller=CALLER)
