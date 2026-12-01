import os
import socket

import pytest

from csb.adapters.executor_server import ChainedAudit, peer_uid
from csb.domain import audit_chain as ac
from csb.domain import exec_wire as w
from tests.unit.executor.harness import Env, mode_of


@pytest.fixture
def env(tmp_path):
    return Env(tmp_path)


class Rec:
    def __init__(self, d):
        self.seq, self.ts, self.event_type, self.payload, self.prev_hash, self.hash = d["seq"], d["ts"], d["type"], d["payload"], d["prev_hash"], d["hash"]


def test_peer_uid_real_socketpair():
    a, b = socket.socketpair()
    assert peer_uid(a) == os.getuid()
    a.close()
    b.close()


def test_audit_chain_verifies_and_resumes(tmp_path):
    p = tmp_path / "d" / "a.jsonl"
    ChainedAudit(p).append("t", {"x": 1})
    ChainedAudit(p).append("t", {"x": 2})  # fresh instance resumes from the file
    recs = [Rec(__import__("json").loads(x)) for x in p.read_text().splitlines()]
    assert ac.verify_chain(recs).ok and [r.seq for r in recs] == [1, 2]
    assert mode_of(p) == 0o600


def test_state_missing_corrupt_or_loose_is_off(env):
    assert env.ex.read_state() == (False, None)
    env.ex.write_state(True)
    assert env.ex.read_state()[0] is True and mode_of(env.state) == 0o600
    env.state.chmod(0o644)
    assert env.ex.read_state() == (False, None)
    env.state.chmod(0o600)
    for junk in ("{", "[]", '{"on":"yes"}', '{"on":1}', ""):
        env.state.write_text(junk)
        assert env.ex.read_state()[0] is False


def test_state_symlink_refused(env, tmp_path):
    env.ex.write_state(True)
    real = tmp_path / "real.json"
    env.state.rename(real)
    env.state.symlink_to(real)
    assert env.ex.read_state()[0] is False


def test_config_loads_and_reloads_on_change(env):
    assert sorted(env.ex.check_config().aliases) == ["db", "web"]
    env.cfg.write_text(env.cfg.read_text().replace("[aliases.db]\n", ""))
    os.utime(env.cfg, ns=(1, 2_000_000_000_000_000_000))
    assert sorted(env.ex.check_config().aliases) == ["web"]


@pytest.mark.parametrize("breakage", ["file_mode", "dir_mode", "owner", "garbage", "missing", "ptr_relative", "v1"])
def test_config_fail_closed(env, breakage):
    if breakage == "file_mode":
        env.cfg.chmod(0o666)
    elif breakage == "dir_mode":
        env.cfg_dir.chmod(0o777)
    elif breakage == "owner":
        env.ex._trusted = os.getuid() + 1
    elif breakage == "garbage":
        env.cfg.write_text("not = [toml")
    elif breakage == "missing":
        env.cfg.unlink()
    elif breakage == "ptr_relative":
        env.pointer.write_text("config.toml")
    elif breakage == "v1":
        env.cfg.write_text(env.cfg.read_text().replace("schema_version = 2", "schema_version = 1"))
    with pytest.raises(w.WireError) as e:
        env.ex.check_config()
    assert e.value.code == "executor_unavailable"


def test_config_cache_invalidated_after_breakage(env):
    env.ex.check_config()
    env.cfg.chmod(0o666)
    with pytest.raises(w.WireError):
        env.ex.check_config()
