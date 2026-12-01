"""X6: unusable config (perms, owner, corrupt, v1, missing) => refuse to start / deny everything."""
import os

import pytest
import pytest_asyncio

from csb.adapters import executor_server
from tests.unit.executor.harness import OWNER, ROOT, Env


@pytest_asyncio.fixture
async def env(tmp_path):
    e = await Env(tmp_path).start()
    e.turn_on()
    yield e
    await e.stop()


def breakers(env):
    return {
        "group_writable": lambda: env.cfg.chmod(0o664),
        "other_writable": lambda: env.cfg.chmod(0o646),
        "dir_writable": lambda: env.cfg_dir.chmod(0o777),
        "wrong_owner": lambda: setattr(env.ex, "_trusted", os.getuid() + 1),
        "corrupt": lambda: env.cfg.write_text("[[["),
        "v1": lambda: env.cfg.write_text("schema_version = 1\n"),
        "unknown_key": lambda: env.cfg.write_text(env.cfg.read_text() + "\nbogus = 1\n"),
        "missing": lambda: env.cfg.unlink(),
        "pointer_gone": lambda: env.pointer.unlink(),
        "pointer_relative": lambda: env.pointer.write_text("config.toml"),
    }


@pytest.mark.parametrize("name", ["group_writable", "other_writable", "dir_writable", "wrong_owner", "corrupt", "v1", "unknown_key",
                                  "missing", "pointer_gone", "pointer_relative"])
@pytest.mark.parametrize("peer", [OWNER, ROOT])
async def test_denies_everything_even_for_owner_and_root(env, name, peer):
    assert (await env.call(env.exec_req(), peer=peer))["ok"]  # sanity: works before breakage
    breakers(env)[name]()
    for body in (env.exec_req(), {"v": 1, "op": "status"}, {"v": 1, "op": "set_on", "on": True, "reason": ""}):
        assert await env.call(body, peer=peer) is None
    assert len(env.ssh_calls()) == 1
    assert any(x["payload"].get("code") == "config_invalid" for x in env.audit_lines())


async def test_recovers_when_fixed(env):
    env.cfg.chmod(0o666)
    assert await env.call(env.exec_req(), peer=OWNER) is None
    env.cfg.chmod(0o644)
    assert (await env.call(env.exec_req(), peer=OWNER))["ok"]


def test_main_refuses_to_start_without_valid_config(monkeypatch, capsys, tmp_path):
    real = executor_server.Executor  # never read the host's real /etc/csb/config-path
    monkeypatch.setattr(executor_server, "Executor", lambda runner: real(runner=runner, pointer=tmp_path / "no-pointer"))
    assert executor_server.main() == 2
    assert "refusing to start" in capsys.readouterr().err
