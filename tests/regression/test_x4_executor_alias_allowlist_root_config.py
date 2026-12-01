"""X4: allowlist comes only from the root-owned config; requests cannot widen it."""
import os

import pytest
import pytest_asyncio

from tests.unit.executor.harness import OWNER, Env


@pytest_asyncio.fixture
async def env(tmp_path):
    e = await Env(tmp_path).start()
    e.turn_on()
    yield e
    await e.stop()


async def test_only_configured_aliases(env):
    assert (await env.call(env.exec_req(alias="web")))["ok"]
    for a in ("other", "WEB", "web2", "localhost", "db "):
        r = await env.call(env.exec_req(alias=a))
        assert r["code"] == "alias_not_allowed"
    assert len(env.ssh_calls()) == 1


async def test_request_fields_cannot_widen(env):
    r = await env.call({**env.exec_req(alias="other"), "aliases": ["other"], "allow": ["other"], "config": "/tmp/x"})
    assert r["code"] == "alias_not_allowed"


async def test_config_edit_applies_on_next_request(env):
    assert (await env.call(env.exec_req(alias="new")))["code"] == "alias_not_allowed"
    env.cfg.write_text(env.cfg.read_text() + "[aliases.new]\n")
    os.utime(env.cfg, ns=(1, 3_000_000_000_000_000_000))
    assert (await env.call(env.exec_req(alias="new")))["ok"]
    assert (await env.call({"v": 1, "op": "status"}))["aliases"] == ["db", "new", "web"]


@pytest.mark.parametrize("breakage", ["file_not_root", "group_writable", "dir_group_writable", "dir_other_writable"])
async def test_config_not_root_owned_or_writable_denies_everything(env, breakage):
    if breakage == "file_not_root":
        env.ex._trusted = os.getuid() + 1
    elif breakage == "group_writable":
        env.cfg.chmod(0o664)
    elif breakage == "dir_group_writable":
        env.cfg_dir.chmod(0o775)
    else:
        env.cfg_dir.chmod(0o757)
    assert await env.call(env.exec_req(), peer=OWNER) is None
    assert env.ssh_calls() == []


async def test_status_reports_allowlist_as_read_from_config(env):
    assert (await env.call({"v": 1, "op": "status"}))["aliases"] == ["db", "web"]


async def test_pointer_perms_checked(env):
    env.pointer.chmod(0o666)
    assert await env.call(env.exec_req()) is None
