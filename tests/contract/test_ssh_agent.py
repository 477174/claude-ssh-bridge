"""SshAgent contract: fake always; real ssh-agent/ssh-add/ssh-keygen when installed."""
from __future__ import annotations

import os
import shutil
import stat
import subprocess

import pytest

from csb.adapters.ssh_agent import OpenSshAgent
from csb.ports import SshAgent
from tests.fakes.ssh_agent import FakeSshAgent

KEY = b"k"


def test_fake_is_port_and_lifecycle():
    a = FakeSshAgent()
    assert isinstance(a, SshAgent) and a.socket_path is None
    assert a.start(KEY, 60) == a.socket_path
    a.stop(); a.stop()
    assert a.socket_path is None


need = pytest.mark.skipif(not all(shutil.which(b) for b in ("ssh-agent", "ssh-add", "ssh-keygen")), reason="openssh client tools missing")


@pytest.fixture
def real_key(tmp_path):
    k = tmp_path / "id"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(k)], check=True)
    return k.read_bytes()


@need
def test_h14_agent_start_stop_socket_perms(tmp_path, real_key):
    rt = tmp_path / "rt"
    a = OpenSshAgent(rt)
    sock = a.start(real_key, 60)
    try:
        assert isinstance(a, SshAgent) and a.socket_path == sock
        assert stat.S_IMODE(os.stat(rt).st_mode) == 0o700
        assert stat.S_IMODE(os.stat(sock).st_mode) == 0o600
        out = subprocess.run(["ssh-add", "-l"], env={**os.environ, "SSH_AUTH_SOCK": sock}, capture_output=True, text=True, check=False)
        assert out.returncode == 0 and "ED25519" in out.stdout
    finally:
        a.stop()
    assert not os.path.exists(sock) and a.socket_path is None
    a.stop()  # idempotent


@need
def test_h14_agent_key_never_on_disk(tmp_path, real_key):
    a = OpenSshAgent(tmp_path / "rt")
    a.start(real_key, 60)
    try:
        for f in (tmp_path / "rt").rglob("*"):
            if f.is_file():
                assert real_key not in f.read_bytes()
        assert [p.name for p in (tmp_path / "rt").iterdir()] == ["agent.sock"]
    finally:
        a.stop()


@need
def test_agent_rejects_garbage_key(tmp_path):
    from csb.errors import SshError
    a = OpenSshAgent(tmp_path / "rt")
    with pytest.raises(SshError):
        a.start(b"not a key", 60)
    assert a.socket_path is None
