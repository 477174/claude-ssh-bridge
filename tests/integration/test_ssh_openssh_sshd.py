"""Integration: real OpenSshExecutor + OpenSshTargetInstaller against a local sshd container (docker)."""
from __future__ import annotations

import shutil
import subprocess
import time

import pytest

from csb.adapters.ssh_openssh import OpenSshExecutor
from csb.adapters.target_installer import OpenSshTargetInstaller
from csb.config.schema import GATE_PATH, AliasCfg, SshCfg
from csb.errors import HostKeyMismatchError
from csb.ports import SshRequest
from tests.fakes.samples import HOST_FP, HOST_KEY

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(shutil.which("docker") is None or shutil.which("ssh-keygen") is None, reason="docker/ssh-keygen missing"),
]

DOCKERFILE = """FROM alpine:3.20
RUN apk add --no-cache openssh sudo && adduser -D deploy && echo 'deploy:*' | chpasswd -e \
 && ssh-keygen -A && echo 'deploy ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/deploy
RUN sed -i 's/^#\\?PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config
EXPOSE 22
CMD ["/usr/sbin/sshd","-D","-e"]
"""
# Minimal POSIX gate honouring the wire format (real gate is WP2's; this only exercises transport).
GATE = r"""#!/bin/sh
set -f
c=$SSH_ORIGINAL_COMMAND
set -- $c
[ "$1" = csb-gate ] && [ "$2" = v1 ] || { echo bad >&2; exit 126; }
shift 2
[ $# -eq 0 ] && { echo "csb-gate ok test"; exit 0; }
args=""
for h in "$@"; do a=$(printf %s "$h" | sed 's/../\\x&/g'); args="$args '$(printf "$a")'"; done
eval "exec $args"
"""


def _run(*a: str, **kw):
    return subprocess.run(a, check=True, capture_output=True, text=True, **kw)


@pytest.fixture(scope="module")
def sshd(tmp_path_factory):
    d = tmp_path_factory.mktemp("sshd")
    (d / "Dockerfile").write_text(DOCKERFILE)
    img = "csb-wp3-sshd-test"
    _run("docker", "build", "-q", "-t", img, str(d))
    for n in ("admin", "bridge"):
        _run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(d / n))
    cid = _run("docker", "run", "-d", "--rm", "-p", "127.0.0.1::22", img).stdout.strip()
    try:
        port = _run("docker", "port", cid, "22/tcp").stdout.strip().rsplit(":", 1)[1]
        _run("docker", "exec", "-u", "deploy", cid, "sh", "-c", "mkdir -p ~/.ssh && chmod 700 ~/.ssh")
        pub = (d / "admin.pub").read_text()
        _run("docker", "exec", "-u", "deploy", cid, "sh", "-c", f"printf %s '{pub}' > ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys")
        for _ in range(50):
            if subprocess.run(["ssh-keyscan", "-p", port, "-t", "ed25519", "127.0.0.1"], capture_output=True, check=False).stdout:
                break
            time.sleep(0.2)
        yield d, port
    finally:
        subprocess.run(["docker", "rm", "-f", cid], capture_output=True, check=False)


async def test_install_run_probe_uninstall(sshd, tmp_path):
    d, port = sshd
    alias = AliasCfg(host="127.0.0.1", port=int(port), user="deploy", host_key_fingerprint=HOST_FP, host_key=HOST_KEY)
    aliases = {"web-1": alias}
    kh = tmp_path / "known_hosts"
    cfgfile = tmp_path / "ssh_config"
    cfgfile.write_text(
        f"Host web-1\n  HostName 127.0.0.1\n  Port {port}\n  User deploy\n  IdentityFile {d / 'bridge'}\n"
    )
    ex = OpenSshExecutor(SshCfg(known_hosts_path=str(kh)), aliases, cfgfile)

    line, fp = await ex.scan_host_key("web-1")
    assert fp.startswith("SHA256:")

    # user's existing access = separate ssh config alias "admin-box"
    user_cfg = tmp_path / "user_ssh_config"
    user_cfg.write_text(
        f"Host admin-box\n  HostName 127.0.0.1\n  Port {port}\n  User deploy\n  IdentityFile {d / 'admin'}\n"
        f"  IdentitiesOnly yes\n  StrictHostKeyChecking no\n  UserKnownHostsFile /dev/null\n"
    )
    wrapper = tmp_path / "ssh"
    wrapper.write_text(f"#!/bin/sh\nexec ssh -F {user_cfg} \"$@\"\n")
    wrapper.chmod(0o755)

    async def yes(_: str) -> bool:
        return True

    inst = OpenSshTargetInstaller(aliases, yes, ssh_bin=str(wrapper), allow_any_source={"web-1"})
    pub = (d / "bridge.pub").read_text().strip()
    auth = f'restrict,command="{GATE_PATH}" {pub}'

    # not yet pinned -> strict checking refuses
    with pytest.raises(Exception):  # noqa: B017  # any executor failure is acceptable: host not pinned
        await ex.probe("web-1")

    await inst.install("web-1", GATE, auth, "mode=open\n", via_user_ssh="admin-box")
    await inst.install("web-1", GATE, auth, "mode=open\n", via_user_ssh="admin-box")  # idempotent
    st = await inst.status("web-1", via_user_ssh="admin-box")
    assert st["installed"] is True and st["conf_installed"] is True
    ak = _run("docker", "exec", "-u", "deploy", _cid(port), "cat", "/home/deploy/.ssh/authorized_keys").stdout
    assert ak.count("# BEGIN csb-bridge web-1") == 1 and pub in ak
    assert "authorized_keys.csb-bak" in _run("docker", "exec", _cid(port), "ls", "/home/deploy/.ssh").stdout

    kh.write_text(line + "\n")
    assert "csb-gate ok" in (await ex.probe("web-1")).stdout
    r = await ex.run(SshRequest("web-1", ("echo", "a b;$(id)"), 10, 4096))
    assert r.exit_status == 0 and r.stdout.strip() == "a b;$(id)"

    # tampered pin -> HostKeyMismatchError
    kh.write_text(line.rsplit(" ", 1)[0] + " " + "AAAAC3NzaC1lZDI1NTE5AAAAIBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB\n")
    with pytest.raises(HostKeyMismatchError):
        await ex.run(SshRequest("web-1", ("uptime",), 10, 4096))

    await inst.uninstall("web-1", via_user_ssh="admin-box")
    st = await inst.status("web-1", via_user_ssh="admin-box")
    assert st["installed"] is False and st["conf_installed"] is False


def _cid(port: str) -> str:
    return _run("docker", "ps", "-q", "--filter", f"publish={port}").stdout.split()[0]
