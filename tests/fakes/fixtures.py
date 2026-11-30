"""pytest plugin: session fixtures needing external binaries/containers (fail instead of skip under CSB_REQUIRE_ALL=1)."""
from __future__ import annotations

import subprocess
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

import pytest

from tests.conftest import ROOT, require, require_bin

IMAGE = "csb-sshd-target:test"


@dataclass(frozen=True)
class SshdTarget:
    host: str
    port: int
    key_path: Path
    known_hosts: Path
    fingerprint: str  # SHA256:...
    host_key_line: str


def _run(*cmd: str, **kw: object) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, check=True, **kw)  # type: ignore[call-overload]


@pytest.fixture(scope="session")
def sshd_target(tmp_path_factory: pytest.TempPathFactory):  # type: ignore[no-untyped-def]
    """Container running sshd + csb-gate (mode=open), restricted authorized_keys for a fresh bridge key."""
    docker = require_bin("docker")
    keygen = require_bin("ssh-keygen")
    keyscan = require_bin("ssh-keyscan")
    require((ROOT / "src/csb/resources/csb-gate.sh").exists(), "src/csb/resources/csb-gate.sh (WP2) not merged")
    d = tmp_path_factory.mktemp("sshd")
    key = d / "id_ed25519"
    _run(keygen, "-q", "-t", "ed25519", "-N", "", "-C", "csb-bridge@test", "-f", str(key))
    _run(docker, "build", "-q", "-t", IMAGE, "-f", str(ROOT / "docker/sshd-target/Dockerfile"), str(ROOT))
    name = f"csb-sshd-{uuid.uuid4().hex[:8]}"
    _run(docker, "run", "-d", "--rm", "--name", name, "-p", "127.0.0.1::22",
         "-e", f"CSB_PUBKEY={(d / 'id_ed25519.pub').read_text().strip()}", IMAGE)
    try:
        port = int(_run(docker, "port", name, "22/tcp").stdout.strip().rsplit(":", 1)[1])
        line = ""
        for _ in range(60):
            r = subprocess.run([keyscan, "-t", "ed25519", "-p", str(port), "127.0.0.1"], capture_output=True, text=True, check=False)
            line = next((ln for ln in r.stdout.splitlines() if ln and not ln.startswith("#")), "")
            if line:
                break
            time.sleep(0.5)
        require(line, "sshd container did not come up")
        kh = d / "known_hosts"
        kh.write_text(line + "\n")
        fp = _run(keygen, "-lf", str(kh)).stdout.split()[1]
        yield SshdTarget("127.0.0.1", port, key, kh, fp, line)
    finally:
        subprocess.run([docker, "rm", "-f", name], capture_output=True, check=False)
