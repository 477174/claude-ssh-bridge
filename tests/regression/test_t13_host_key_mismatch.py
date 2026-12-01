"""T13: host key mismatch is a hard, typed failure; strict checking is always on and never downgradable."""
from __future__ import annotations

import pytest

from csb.adapters.ssh_openssh import OpenSshExecutor
from csb.config.schema import AliasCfg, SshCfg
from csb.errors import HostKeyMismatchError
from csb.ports import SshRequest
from tests.contract._fake_ssh import calls, make_fake_ssh
from tests.fakes.samples import HOST_FP, HOST_KEY

A = AliasCfg(host="web.example.com", user="deploy", host_key_fingerprint=HOST_FP, host_key=HOST_KEY)

TICKET = "1000000-1000060-" + "a" * 32 + "-" + "b" * 64 + "-" + "c" * 64  # v2 wire shape (never verified here: fake ssh)
SOCK = "/run/csb/agent.sock"


async def test_t13_host_key_mismatch_raises_and_strict(tmp_path):
    e = OpenSshExecutor(SshCfg(ssh_bin=str(make_fake_ssh(tmp_path, "hostkey")), known_hosts_path=str(tmp_path / "kh")), {"web-1": A}, tmp_path / "c", agent_sock=lambda: SOCK)
    with pytest.raises(HostKeyMismatchError):
        await e.run(SshRequest("web-1", ("uptime",), 5, 1024, agent_sock=SOCK, ticket=TICKET))
    with pytest.raises(HostKeyMismatchError):
        await e.probe("web-1")
    argv = calls(tmp_path)[0]["argv"]
    assert "StrictHostKeyChecking=yes" in argv
    assert not any("StrictHostKeyChecking=no" in a or "accept-new" in a for a in argv)
    assert f"UserKnownHostsFile={tmp_path / 'kh'}" in argv
