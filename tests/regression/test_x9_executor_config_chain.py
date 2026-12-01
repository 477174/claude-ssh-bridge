"""X9: the executor refuses a config whose file OR any parent dir (up to /) the service user could replace; symlink/dir swaps too."""
import os

import pytest
import pytest_asyncio

from tests.unit.executor.harness import OWNER, ROOT, Env


@pytest_asyncio.fixture
async def env(tmp_path):
    e = await Env(tmp_path).start()
    e.turn_on()
    yield e
    await e.stop()


async def _denied(env, peer):
    return await env.call(env.exec_req(), peer=peer) is None


def _grandparent_writable(env): env.cfg_dir.parent.chmod(0o777)


def _dir_swap(env):  # the real dir is moved away, a symlink to an attacker dir (world-writable) takes its place
    evil = env.tmp / "evil"
    evil.mkdir()
    (evil / "config.toml").write_text(env.cfg.read_text())
    (evil / "config.toml").chmod(0o644)
    evil.chmod(0o777)
    env.pointer.write_text(str(evil / "config.toml"))


def _file_symlink(env):  # config replaced by a symlink into a world-writable dir
    evil = env.tmp / "evil2"
    evil.mkdir()
    (evil / "c").write_text(env.cfg.read_text())
    (evil / "c").chmod(0o644)
    evil.chmod(0o777)
    env.cfg.unlink()
    env.cfg.symlink_to(evil / "c")


def _pointer_dir_writable(env): env.pointer.parent.chmod(0o775)


@pytest.mark.parametrize("brk", [_grandparent_writable, _dir_swap, _file_symlink, _pointer_dir_writable])
@pytest.mark.parametrize("peer", [OWNER, ROOT])
async def test_untrusted_chain_denied(env, brk, peer):
    assert (await env.call(env.exec_req(), peer=peer))["ok"]
    brk(env)
    assert await _denied(env, peer)
    assert len(env.ssh_calls()) == 1


@pytest.mark.skipif(os.geteuid() != 0, reason="chown needs root")
async def test_service_user_owned_ancestor_denied(env):
    env.ex._trusted = 0
    os.chown(env.cfg_dir.parent, 65534, 65534)
    assert await _denied(env, ROOT)
