"""X3: argv only, per-arg shlex.quote for the remote; alias can never inject ssh options."""
import shlex

import pytest
import pytest_asyncio

from tests.unit.executor.harness import Env

EVIL = [
    ["echo", "a; touch /tmp/pwn"], ["echo", "$(touch /tmp/pwn)"], ["echo", "`id`"], ["echo", "it's"], ["echo", 'a"b'],
    ["echo", "line1\nline2"], ["echo", "a && b || c | d > e < f"], ["echo", "*", "?", "~", "$HOME", "${IFS}"], ["echo", "-n", "--", "-e"],
    ["echo", "\\"], ["echo", "tab\there"], ["echo", "é✓"], ["echo", "'; id; '"], ["echo", " "], ["a b"],
]


@pytest_asyncio.fixture
async def env(tmp_path):
    e = await Env(tmp_path).start()
    e.turn_on()
    yield e
    await e.stop()


@pytest.mark.parametrize("argv", EVIL)
async def test_remote_string_roundtrips_and_is_single_arg(env, argv):
    assert (await env.call(env.exec_req(argv)))["ok"]
    sent = env.ssh_calls()[-1]["argv"]
    remote = sent[-1]
    assert sent[-3:-1] == ["--", "web"]  # exactly one remote arg, after `-- alias`
    assert shlex.split(remote) == argv  # the remote shell would reconstruct the exact argv
    assert remote == " ".join(shlex.quote(a) for a in argv)


@pytest.mark.parametrize("alias", ["-oProxyCommand=id", "web;id", "web id", "web\nid", "$(id)", "web`id`", "", "../web", "web/x"])
async def test_alias_injection_rejected_before_spawn(env, alias):
    r = await env.call(env.exec_req(alias=alias))
    assert r["code"] == "alias_not_allowed"
    assert env.ssh_calls() == []


async def test_argv_must_be_list_of_strings_not_a_command_line(env):
    for bad in ("ls -la; id", [["ls"]], [1], [None], ["ls", ""], ["l\0s"]):
        r = await env.call({**env.exec_req(), "argv": bad})
        assert r["code"] == "ssh_error" and r["message"] == "invalid_argv"
    assert env.ssh_calls() == []


async def test_no_shell_in_spawn(env):
    await env.call(env.exec_req(["echo", "$(id)"]))
    assert env.runs[-1]["argv"][0] == str(env.ssh)  # exec'd directly (create_subprocess_exec), never via sh -c
