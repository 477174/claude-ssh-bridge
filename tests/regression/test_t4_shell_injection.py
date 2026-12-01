"""T4: alias/argv can never reach a local or remote shell as syntax."""
from __future__ import annotations

import pytest

from csb.adapters.ssh_openssh import OpenSshExecutor, encode_remote_command
from csb.config.schema import AliasCfg, SshCfg
from csb.errors import AliasNotAllowedError
from csb.ports import SshRequest
from tests.contract._fake_ssh import calls, make_fake_ssh
from tests.fakes.samples import HOST_FP, HOST_KEY

A = AliasCfg(host="web.example.com", user="deploy", host_key_fingerprint=HOST_FP, host_key=HOST_KEY)
PAYLOADS = ["; touch /tmp/pwn", "$(touch /tmp/pwn)", "`id`", "a && b", "x | y", "'; rm -rf / #", "a\nb", "-oProxyCommand=id"]

TICKET = "1000000-1000060-" + "a" * 32 + "-" + "b" * 64 + "-" + "c" * 64  # v2 wire shape (never verified here: fake ssh)
SOCK = "/run/csb/agent.sock"


@pytest.mark.parametrize("p", PAYLOADS)
async def test_t4_shell_injection_alias_and_argv(tmp_path, p):
    exe = make_fake_ssh(tmp_path)
    e = OpenSshExecutor(SshCfg(ssh_bin=str(exe)), {"web-1": A}, tmp_path / "c")
    await e.run(SshRequest("web-1", ("echo", p), 5, 1024, agent_sock=SOCK, ticket=TICKET))
    remote = calls(tmp_path)[0]["argv"][-1]
    assert set(remote.removeprefix("csb-gate v2 ")) <= set("0123456789abcdef '-")
    assert p not in remote
    assert remote == encode_remote_command(["echo", p], TICKET)


@pytest.mark.parametrize("alias", PAYLOADS + ["-oProxyCommand=id", "web-1;id", "web-1 ", ""])
async def test_t4_hostile_alias_rejected_before_spawn(tmp_path, alias):
    exe = make_fake_ssh(tmp_path)
    e = OpenSshExecutor(SshCfg(ssh_bin=str(exe)), {"web-1": A, alias: A}, tmp_path / "c")
    with pytest.raises(AliasNotAllowedError):
        await e.run(SshRequest(alias, ("uptime",), 5, 1024, agent_sock=SOCK, ticket=TICKET))
    assert calls(tmp_path) == []
