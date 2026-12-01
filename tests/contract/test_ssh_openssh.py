"""Contract: real OpenSshExecutor against a fake `ssh` binary (no network)."""
from __future__ import annotations

import pytest

from csb.adapters.ssh_openssh import OpenSshExecutor, encode_remote_command, fingerprint_sha256
from csb.config.schema import AliasCfg, SshCfg
from csb.errors import (
    AliasNotAllowedError,
    BridgeLockedError,
    HostKeyMismatchError,
    SshError,
    SshTimeoutError,
)
from csb.ports import SshExecutor, SshRequest
from tests.contract._fake_ssh import calls, make_fake_ssh, set_mode
from tests.fakes.samples import HOST_FP, HOST_KEY

ALIAS = AliasCfg(host="web.example.com", user="deploy", host_key_fingerprint=HOST_FP, host_key=HOST_KEY)


@pytest.fixture
def ex(tmp_path):
    exe = make_fake_ssh(tmp_path)
    cfg = SshCfg(ssh_bin=str(exe), known_hosts_path=str(tmp_path / "kh"))
    return OpenSshExecutor(cfg, {"web-1": ALIAS}, tmp_path / "config"), tmp_path


TICKET = "1000000-1000060-" + "a" * 32 + "-" + "b" * 64 + "-" + "c" * 64
SOCK = "/run/csb/agent.sock"


def req(argv=("uptime",), alias="web-1", timeout=10, cap=4096, ticket=TICKET, sock=SOCK):
    return SshRequest(alias, tuple(argv), timeout, cap, agent_sock=sock, ticket=ticket)


def test_satisfies_port(ex):
    assert isinstance(ex[0], SshExecutor)


async def test_run_ok_and_flags(ex):
    e, d = ex
    r = await e.run(req(("ls", "/tmp")))
    assert r.exit_status == 0 and r.stdout.strip() == "ok" and not r.truncated
    argv = calls(d)[0]["argv"]
    for flag in ("-a", "-x", "-T", "-F", "BatchMode=yes", "StrictHostKeyChecking=yes",
                 "ClearAllForwardings=yes", "GlobalKnownHostsFile=/dev/null", "ConnectTimeout=10"):
        assert flag in argv
    assert any(a.startswith("UserKnownHostsFile=") and a.endswith("kh") for a in argv)
    assert argv[-3:-1] == ["web-1", "--"]
    assert argv[-1] == encode_remote_command(["ls", "/tmp"], TICKET)


async def test_h1_ssh_wire_v2_args(ex):
    e, d = ex
    await e.run(req(("ls", "-la", "/var/log")))
    assert calls(d)[0]["argv"][-1] == f"csb-gate v2 {TICKET} 6c73 2d6c61 2f7661722f6c6f67"


async def test_h1_run_without_ticket_refused_before_spawn(ex):
    e, d = ex
    with pytest.raises(SshError):
        await e.run(req(ticket=None))
    assert calls(d) == []


async def test_h14_ssh_uses_agent_sock(ex):
    e, d = ex
    await e.run(req())
    argv = calls(d)[0]["argv"]
    assert f"IdentityAgent={SOCK}" in argv
    assert not any(a.startswith("IdentityFile") for a in argv)


async def test_h14_run_locked_raises_before_spawn(ex):
    e, d = ex
    with pytest.raises(BridgeLockedError):
        await e.run(req(sock=None))
    assert calls(d) == []


def test_wire_format_is_hex_only():
    cmd = encode_remote_command(["echo", "a b; $(x)"], TICKET)
    assert cmd.startswith(f"csb-gate v2 {TICKET} ")
    assert set(cmd.removeprefix("csb-gate v2 ")) <= set("0123456789abcdef -")


@pytest.mark.parametrize("bad", ["", "a b", "x;y", "ABC", "$(id)"])
def test_encode_rejects_bad_ticket(bad):
    with pytest.raises(SshError):
        encode_remote_command(["ls"], bad)


@pytest.mark.parametrize("bad", [[], [""], ["a\0b"]])
def test_encode_rejects(bad):
    with pytest.raises(SshError):
        encode_remote_command(bad, TICKET)


async def test_probe(ex):
    e, d = ex
    e._agent_sock = lambda: SOCK
    r = await e.probe("web-1")
    assert r.exit_status == 0
    assert calls(d)[0]["argv"][-1] == "csb-gate v2 ping"


async def test_h1_probe_ping_needs_agent(ex):
    e, d = ex
    with pytest.raises(BridgeLockedError):
        await e.probe("web-1")
    assert calls(d) == []


async def test_unknown_alias(ex):
    with pytest.raises(AliasNotAllowedError):
        await ex[0].run(req(alias="nope"))


async def test_exit255_is_ssh_error(ex):
    e, d = ex
    set_mode(d, "fail255")
    with pytest.raises(SshError) as ei:
        await e.run(req())
    assert type(ei.value) is SshError


async def test_hostkey_mismatch(ex):
    e, d = ex
    set_mode(d, "hostkey")
    with pytest.raises(HostKeyMismatchError):
        await e.run(req())


async def test_timeout(ex):
    e, d = ex
    set_mode(d, "hang")
    with pytest.raises(SshTimeoutError):
        await e.run(req(timeout=1))


def test_fingerprint_vector():
    # sha256 of b"abc" blob
    import base64
    assert fingerprint_sha256(base64.b64encode(b"abc").decode()) == "SHA256:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0"
