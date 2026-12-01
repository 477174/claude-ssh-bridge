"""Integration: real csb-gate v2 + OpenSshTargetInstaller against a local sshd container (docker).
Tickets are hand-minted here (python hmac, wire per CONTRACT-AMENDMENT-7 §1) so the test is independent of the bridge-side minter/executor."""
from __future__ import annotations

import hashlib
import hmac
import secrets
import shutil
import subprocess
import time

import pytest

from csb.adapters.target_installer import OpenSshTargetInstaller
from csb.config.generators import gate
from csb.config.schema import GATE_NONCE_DIR, GATE_PATH, GATE_TICKET_KEY_PATH, AliasCfg
from tests.fakes.samples import HOST_FP, HOST_KEY

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(shutil.which("docker") is None or shutil.which("ssh-keygen") is None, reason="docker/ssh-keygen missing"),
]

DOCKERFILE = """FROM alpine:3.20
RUN apk add --no-cache openssh && ssh-keygen -A && echo 'root:*' | chpasswd -e
RUN sed -i 's/^#\\?PasswordAuthentication.*/PasswordAuthentication no/; s/^#\\?PermitRootLogin.*/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config
EXPOSE 22
CMD ["/usr/sbin/sshd","-D","-e"]
"""
ALIAS = "web-1"


def _run(*a: str, **kw):
    return subprocess.run(a, check=True, capture_output=True, text=True, **kw)


@pytest.fixture(scope="module")
def sshd(tmp_path_factory):
    d = tmp_path_factory.mktemp("sshd")
    (d / "Dockerfile").write_text(DOCKERFILE)
    img = "csb-ha-sshd-test"
    _run("docker", "build", "-q", "-t", img, str(d))
    for n in ("admin", "bridge"):
        _run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(d / n))
    cid = _run("docker", "run", "-d", "--rm", "-p", "127.0.0.1::22", img).stdout.strip()
    try:
        port = _run("docker", "port", cid, "22/tcp").stdout.strip().rsplit(":", 1)[1]
        _run("docker", "exec", cid, "sh", "-c", "mkdir -p /root/.ssh && chmod 700 /root/.ssh")
        pub = (d / "admin.pub").read_text()
        _run("docker", "exec", cid, "sh", "-c", f"printf %s '{pub}' > /root/.ssh/authorized_keys && chmod 600 /root/.ssh/authorized_keys")
        for _ in range(50):
            if subprocess.run(["ssh-keyscan", "-p", port, "-t", "ed25519", "127.0.0.1"], capture_output=True, check=False).stdout:
                break
            time.sleep(0.2)
        yield d, port, cid
    finally:
        subprocess.run(["docker", "rm", "-f", cid], capture_output=True, check=False)
        subprocess.run(["docker", "rmi", img], capture_output=True, check=False)


def _ticket(key: str, hostkey_line: str, argv: list[str], now: int) -> str:
    fp = hashlib.sha256(" ".join(hostkey_line.split()[:2]).encode()).hexdigest()
    args = " ".join(a.encode().hex() for a in argv)
    nonce, rh = secrets.token_hex(16), hashlib.sha256(b"req").hexdigest()
    msg = "\n".join(["csb-ticket", "v2", ALIAS, fp, args, rh, nonce, str(now), str(now + 60)])
    mac = hmac.new(bytes.fromhex(key), msg.encode(), hashlib.sha256).hexdigest()
    return f"csb-gate v2 {now}-{now + 60}-{nonce}-{rh}-{mac} {args}"


async def test_install_ticket_rotate_prune_uninstall(sshd, tmp_path):
    d, port, cid = sshd
    aliases = {ALIAS: AliasCfg(host="127.0.0.1", port=int(port), user="root", host_key_fingerprint=HOST_FP, host_key=HOST_KEY)}
    user_cfg = tmp_path / "user_ssh_config"
    user_cfg.write_text(
        f"Host admin-box\n  HostName 127.0.0.1\n  Port {port}\n  User root\n  IdentityFile {d / 'admin'}\n"
        f"  IdentitiesOnly yes\n  StrictHostKeyChecking no\n  UserKnownHostsFile /dev/null\n"
        f"Host {ALIAS}\n  HostName 127.0.0.1\n  Port {port}\n  User root\n  IdentityFile {d / 'bridge'}\n"
        f"  IdentitiesOnly yes\n  StrictHostKeyChecking no\n  UserKnownHostsFile /dev/null\n"
    )
    wrapper = tmp_path / "ssh"
    wrapper.write_text(f"#!/bin/sh\nexec ssh -F {user_cfg} \"$@\"\n")
    wrapper.chmod(0o755)

    async def yes(_: str) -> bool:
        return True

    def bridge(cmd: str) -> subprocess.CompletedProcess[str]:  # what the bridge key can do: only the forced command
        return subprocess.run([str(wrapper), "-T", ALIAS, cmd], capture_output=True, text=True, check=False)

    inst = OpenSshTargetInstaller(aliases, yes, ssh_bin=str(wrapper), allow_any_source={ALIAS})
    pub = (d / "bridge.pub").read_text().strip()
    auth = f'restrict,command="{GATE_PATH}" {pub}'
    conf = gate.render_conf("enforce", ["rm -rf *"], [])
    key = secrets.token_hex(32)
    hostkey = _run("docker", "exec", cid, "cat", "/etc/ssh/ssh_host_ed25519_key.pub").stdout.strip()

    await inst.install(ALIAS, gate.script(), auth, conf, via_user_ssh="admin-box", ticket_key=key)
    await inst.install(ALIAS, gate.script(), auth, conf, via_user_ssh="admin-box")  # idempotent, key untouched
    st = await inst.status(ALIAS, via_user_ssh="admin-box")
    assert st["installed"] and st["ticket_key"] is True and st["gate_version"] == "2" and len(st["hostkey_fp"]) == 64
    assert _run("docker", "exec", cid, "stat", "-c", "%a", GATE_TICKET_KEY_PATH).stdout.strip() == "600"
    assert _run("docker", "exec", cid, "stat", "-c", "%a", GATE_NONCE_DIR).stdout.strip() == "700"

    assert bridge("csb-gate v2 ping").stdout.split()[:3] == ["csb-gate", "ok", "2"] and bridge("csb-gate v2 ping").stdout.split()[-1] == "yes"
    assert bridge("csb-gate v1").returncode == 126  # v1 refused
    now = int(time.time())
    t = _ticket(key, hostkey, ["echo", "a b;$(id)"], now)
    r = bridge(t)
    assert r.returncode == 0 and r.stdout.strip() == "a b;$(id)"
    assert bridge(t).returncode == 126  # replay
    assert bridge(_ticket(secrets.token_hex(32), hostkey, ["id"], now)).returncode == 126  # forged
    assert bridge("csb-gate v2 " + " ".join(a.encode().hex() for a in ["id"])).returncode == 126  # key-only attack: no ticket

    # rotate: old key stops working, new one works
    new = secrets.token_hex(32)
    await inst.rotate_ticket_key(ALIAS, new, via_user_ssh="admin-box")
    assert bridge(_ticket(key, hostkey, ["id"], int(time.time()))).returncode == 126
    assert bridge(_ticket(new, hostkey, ["echo", "ok"], int(time.time()))).stdout.strip() == "ok"

    # prune: only csb backups
    _run("docker", "exec", cid, "sh", "-c", "touch /root/.ssh/authorized_keys.bak.legacy /root/.ssh/authorized_keys.csb-bak.20200101000000")
    would = await inst.prune_backups(ALIAS, 1, via_user_ssh="admin-box", dry_run=True)
    assert all(".csb-bak." in p for p in would)
    removed = await inst.prune_backups(ALIAS, 1, via_user_ssh="admin-box")
    assert any(p.endswith("authorized_keys.csb-bak.20200101000000") for p in removed)
    assert "authorized_keys.bak.legacy" in _run("docker", "exec", cid, "ls", "/root/.ssh").stdout

    await inst.uninstall(ALIAS, via_user_ssh="admin-box")
    st = await inst.status(ALIAS, via_user_ssh="admin-box")
    assert st["installed"] is False and st["ticket_key"] is False
