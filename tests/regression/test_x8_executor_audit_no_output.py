"""X8: every exec/probe/set_on/denial is audited with a verifiable hash chain; command output is NEVER written."""
import json
import stat
import sys

import pytest_asyncio

from csb.domain import audit_chain as ac
from tests.unit.executor.harness import OTHER, OWNER, Env

LEAK = "TOPSECRET-OUTPUT-9f3"


@pytest_asyncio.fixture
async def env(tmp_path):
    e = await Env(tmp_path).start()
    e.ssh.write_text(f"#!{sys.executable}\nimport sys\nprint('{LEAK}'); sys.stderr.write('{LEAK}-err')\n")
    e.turn_on()
    yield e
    await e.stop()


class R:
    def __init__(self, d):
        self.seq, self.ts, self.event_type, self.payload, self.prev_hash, self.hash = d["seq"], d["ts"], d["type"], d["payload"], d["prev_hash"], d["hash"]


async def test_exec_audited_without_output(env):
    r = await env.call(env.exec_req(["echo", "a" * 5000]))
    assert LEAK in r["stdout"]  # the caller gets output ...
    assert LEAK not in env.audit_text()  # ... the audit never does
    _start, end = [x["payload"] for x in env.audit_lines() if x["type"].startswith("executor.exec")]
    assert end["op"] == "exec" and end["peer_uid"] and end["alias"] == "web" and end["exit_status"] == 0
    assert end["bytes"] == len(LEAK) * 2 + 1 + 4 and end["duration_ms"] >= 0
    assert len(end["argv"][1]) <= 2001  # clipped to audit.max_arg_chars (+ ellipsis)


async def test_all_paths_audited_and_chain_verifies(env):
    await env.call({"v": 1, "op": "probe", "alias": "db"})
    await env.call(env.exec_req(alias="nope"))
    await env.call({"v": 1, "op": "set_on", "on": False, "reason": "idle"})
    await env.call(env.exec_req())  # off
    await env.call(env.exec_req(), peer=OTHER)  # denied
    await env.call(env.exec_req(), peer=OWNER)  # off
    lines = env.audit_lines()
    codes = [x["payload"].get("code") for x in lines]
    assert {"alias_not_allowed", "bridge_disabled", "access_denied"} <= set(codes)
    assert any(x["type"] == "executor.set_on" and x["payload"]["on"] is False for x in lines)
    assert ac.verify_chain([R(x) for x in lines]).ok


async def test_tamper_detected(env):
    await env.call(env.exec_req())
    lines = env.audit_lines()
    lines[0]["payload"]["alias"] = "evil"
    assert not ac.verify_chain([R(x) for x in lines]).ok


async def test_error_paths_never_log_output(env):
    env.ssh.write_text(f"#!{sys.executable}\nimport sys\nsys.stderr.write('{LEAK} Host key verification failed.')\nsys.exit(255)\n")
    r = await env.call(env.exec_req())
    assert r["code"] == "host_key_mismatch"
    assert LEAK not in env.audit_text()


async def test_audit_file_mode_0600(env):
    await env.call(env.exec_req())
    assert stat.S_IMODE(env.audit.stat().st_mode) == 0o600


async def test_unwritable_audit_fails_closed_no_spawn(env):
    env.audit.parent.mkdir(parents=True, exist_ok=True)
    env.audit.mkdir()  # a directory where the file should be: append raises OSError
    r = await env.call(env.exec_req())
    assert r["ok"] is False and r["code"] == "executor_unavailable"
    assert env.runs == []


async def test_no_request_secret_material_beyond_argv(env):
    await env.call({**env.exec_req(), "token": "SEKRET-TOKEN"})
    assert "SEKRET-TOKEN" not in env.audit_text()
    assert json.loads(env.audit_text().splitlines()[0])["seq"] == 1
