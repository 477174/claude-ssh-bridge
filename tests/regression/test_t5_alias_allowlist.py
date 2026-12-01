"""T5: alias outside allowlist / option smuggling; no ProxyJump/user config leak."""
from __future__ import annotations

import pytest

from csb.adapters.ssh_openssh import OpenSshExecutor
from csb.config.schema import AliasCfg, SshCfg
from csb.errors import AliasNotAllowedError
from csb.ports import SshRequest
from tests.contract._fake_ssh import calls, make_fake_ssh
from tests.fakes.samples import HOST_FP, HOST_KEY

A = AliasCfg(host="web.example.com", user="deploy", host_key_fingerprint=HOST_FP, host_key=HOST_KEY)

TICKET = "1000000-1000060-" + "a" * 32 + "-" + "b" * 64 + "-" + "c" * 64  # v2 wire shape (never verified here: fake ssh)
SOCK = "/run/csb/agent.sock"


def _ex(tmp_path):
    return OpenSshExecutor(SshCfg(ssh_bin=str(make_fake_ssh(tmp_path))), {"web-1": A}, tmp_path / "c")


async def test_t5_alias_outside_allowlist(tmp_path):
    with pytest.raises(AliasNotAllowedError):
        await _ex(tmp_path).run(SshRequest("other", ("uptime",), 5, 1024, agent_sock=SOCK, ticket=TICKET))
    with pytest.raises(AliasNotAllowedError):
        await _ex(tmp_path).probe("other")
    with pytest.raises(AliasNotAllowedError):
        await _ex(tmp_path).scan_host_key("other")
    assert calls(tmp_path) == []


async def test_t5_proxyjump_to_unlisted_host(tmp_path):
    """No -J/ProxyJump/ProxyCommand ever on the CLI; own -F only, so the user's config can't inject one."""
    e = _ex(tmp_path)
    await e.run(SshRequest("web-1", ("-J", "evil.example.com"), 5, 1024, agent_sock=SOCK, ticket=TICKET))
    argv = calls(tmp_path)[0]["argv"]
    head = argv[: argv.index("web-1")]
    assert "-J" not in head and not any("Proxy" in a for a in head)
    assert argv[argv.index("-F") + 1] == str(tmp_path / "c")
    assert "ForwardAgent" not in " ".join(head)
