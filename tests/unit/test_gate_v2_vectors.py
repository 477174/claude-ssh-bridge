"""WP-A: csb-gate v2 against tests/fixtures/gate_wire_v2.json (h1_gate_*). Shells: dash, sh, busybox ash, bash --posix (those present)."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import shutil
import stat
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
GATE = ROOT / "src/csb/resources/csb-gate.sh"
V = json.loads((ROOT / "tests/fixtures/gate_wire_v2.json").read_text())
ENV = V["gate_env"]
CASES = V["cases"]


def _shells() -> list[list[str]]:
    out = [[p] for p in (shutil.which("dash"), shutil.which("sh")) if p]
    if shutil.which("busybox"):
        out.append([shutil.which("busybox") or "", "ash"])
    if shutil.which("bash"):
        out.append([shutil.which("bash") or "", "--posix"])
    return out


SHELLS = _shells()
IDS = [" ".join(s[-1:]) if len(s) > 1 else Path(s[0]).name for s in SHELLS]
pytestmark = pytest.mark.skipif(not SHELLS or not shutil.which("sha256sum"), reason="no shell/sha256sum")


class Env:
    def __init__(self, tmp: Path, *, key: str | None = ENV["ticket_key"], conf_extra: str = "") -> None:
        self.tmp = tmp
        (tmp / "nonces").mkdir(exist_ok=True)
        (tmp / "pub").write_text(ENV["hostkey_pub_line"] + " root@host\n")
        if key is not None:
            (tmp / "ticket.key").write_text(key + "\n")
        (tmp / "gate.conf").write_text(
            f"mode=enforce\nalias={ENV['alias']}\nhostkey_pub={tmp / 'pub'}\nskew={ENV['skew_s']}\ndeny=rm -rf *\n" + conf_extra)
        (tmp / "bin").mkdir(exist_ok=True)

    def run(self, shell: list[str], cmd: str, now: int, *, extra_env: dict[str, str] | None = None):
        env = {
            "PATH": f"{self.tmp / 'bin'}:/usr/bin:/bin", "SSH_ORIGINAL_COMMAND": cmd, "CSB_GATE_TEST": "1",
            "CSB_GATE_CONF": str(self.tmp / "gate.conf"), "CSB_GATE_KEY": str(self.tmp / "ticket.key"),
            "CSB_GATE_NONCE_DIR": str(self.tmp / "nonces"), "CSB_GATE_NOW": str(now), **(extra_env or {}),
        }
        return subprocess.run([*shell, str(GATE)], env=env, capture_output=True, text=True, check=False)


def test_h1_gate_hmac_kat():
    kat = V["hmac_sha256_kat"]
    assert hmac.new(bytes.fromhex(kat["key_hex"]), kat["message"].encode(), hashlib.sha256).hexdigest() == kat["mac"]
    mv = V["mint_vector"]
    assert hmac.new(bytes.fromhex(ENV["ticket_key"]), mv["mac_input"].encode(), hashlib.sha256).hexdigest() == mv["mac"]
    assert hashlib.sha256(ENV["hostkey_pub_line"].encode()).hexdigest() == ENV["hostkey_fp"]


@pytest.mark.parametrize("shell", SHELLS, ids=IDS)
@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_h1_gate_vectors(shell, case, tmp_path):
    e = Env(tmp_path)
    for n in case["prior_used_nonces"]:
        (tmp_path / "nonces" / n).mkdir()
    r = e.run(shell, case["ssh_original_command"], case["gate_now"])
    if case["expect"] == "exec":
        assert r.returncode == 0, r.stderr
        assert r.stdout != ""  # `ls -la /var/log` produced output
        assert (tmp_path / "nonces" / "1000060-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").is_dir()
    elif case["expect"] == "ping":
        assert re.match(ENV["ping_reply_regex"], r.stdout.strip()) and r.returncode == 0
        assert r.stdout.strip().endswith("yes")
    else:
        assert r.returncode == 126 and r.stdout == ""
        assert case["expect_reason"] in r.stderr
        spent = sorted(p.name for p in (tmp_path / "nonces").iterdir())
        if case["expect_reason"] in ("denied by policy", "not permitted in readonly mode"):
            # the ticket verified (and is spent: single use) before the policy refused the command
            assert spent == sorted([*case["prior_used_nonces"], "1000060-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"])
        elif case["expect_reason"] != "replay":  # refused tickets never reach the nonce store
            assert spent == sorted(case["prior_used_nonces"])


@pytest.mark.parametrize("shell", SHELLS, ids=IDS)
def test_h1_gate_ping_without_key(shell, tmp_path):
    r = Env(tmp_path, key=None).run(shell, "csb-gate v2 ping", 1000010)
    assert re.match(ENV["ping_reply_regex"], r.stdout.strip()) and r.stdout.strip().endswith("no")


@pytest.mark.parametrize("shell", SHELLS, ids=IDS)
def test_h1_gate_no_key_fails_closed(shell, tmp_path):
    r = Env(tmp_path, key=None).run(shell, CASES[0]["ssh_original_command"], 1000010)
    assert r.returncode == 126 and r.stdout == ""


@pytest.mark.parametrize("shell", SHELLS, ids=IDS)
def test_h1_gate_v1_refused(shell, tmp_path):
    e = Env(tmp_path)
    for cmd in ("csb-gate v1", "csb-gate v1 6c73"):
        r = e.run(shell, cmd, 1000010)
        assert r.returncode == 126 and "v1 unsupported" in r.stderr and r.stdout == ""


@pytest.mark.parametrize("shell", SHELLS, ids=IDS)
def test_h1_gate_mode_open_refused(shell, tmp_path):
    e = Env(tmp_path)
    (tmp_path / "gate.conf").write_text("mode=open\nalias=web-1\n")
    assert e.run(shell, CASES[0]["ssh_original_command"], 1000010).returncode == 126


@pytest.mark.parametrize("shell", SHELLS, ids=IDS)
def test_h1_gate_test_hooks_ignored_in_sshd_context(shell, tmp_path):
    r = Env(tmp_path).run(shell, CASES[0]["ssh_original_command"], 1000010, extra_env={"SSH_CONNECTION": "203.0.113.1 1 203.0.113.2 22"})
    assert r.returncode == 126  # real /etc/csb paths used => missing gate.conf
    r = Env(tmp_path).run(shell, CASES[0]["ssh_original_command"], 1000010, extra_env={"CSB_GATE_TEST": "0"})
    assert r.returncode == 126


def test_h1_gate_concurrent_replay(tmp_path):
    e = Env(tmp_path)
    cmd = CASES[0]["ssh_original_command"]
    with ThreadPoolExecutor(16) as ex:
        rs = list(ex.map(lambda _: e.run(SHELLS[0], cmd, 1000010), range(16)))
    assert sum(r.returncode == 0 for r in rs) == 1
    assert sum(r.returncode == 126 and "replay" in r.stderr for r in rs) == 15


@pytest.mark.parametrize("shell", SHELLS, ids=IDS)
def test_h1_nonce_gc_and_cap(shell, tmp_path):
    e = Env(tmp_path)
    nd = tmp_path / "nonces"
    (nd / f"{1000010 - 301}-{'b' * 32}").mkdir()  # expired > 300 s ago => collected
    (nd / f"{1000010 - 299}-{'c' * 32}").mkdir()  # still inside the window => kept
    assert e.run(shell, CASES[0]["ssh_original_command"], 1000010).returncode == 0
    names = {p.name for p in nd.iterdir()}
    assert f"{1000010 - 301}-{'b' * 32}" not in names and f"{1000010 - 299}-{'c' * 32}" in names
    # cap: > 10000 live entries => refuse a fresh, correctly MACed ticket
    for i in range(10000):
        (nd / f"2000000-{i:032x}").mkdir()
    r = e.run(shell, _wire("b" * 32), 1000010)
    assert r.returncode == 126 and "nonce store full" in r.stderr


def _wire(nonce: str) -> str:
    mv = V["mint_vector"]
    args = " ".join(a.encode().hex() for a in mv["argv"])
    msg = "\n".join(["csb-ticket", "v2", ENV["alias"], ENV["hostkey_fp"], args, mv["request_hash"], nonce,
                     str(mv["iat"]), str(mv["exp"])])
    mac = hmac.new(bytes.fromhex(ENV["ticket_key"]), msg.encode(), hashlib.sha256).hexdigest()
    return f"csb-gate v2 {mv['iat']}-{mv['exp']}-{nonce}-{mv['request_hash']}-{mac} {args}"


def test_h1_wire_helper_matches_vector():
    assert _wire(V["mint_vector"]["nonce"]) == V["mint_vector"]["wire"]


@pytest.mark.parametrize("shell", SHELLS, ids=IDS)
def test_h1_gate_log_no_args(shell, tmp_path):
    e = Env(tmp_path)
    logf = tmp_path / "logger.out"
    fake = tmp_path / "bin" / "logger"
    fake.write_text(f'#!/bin/sh\nprintf "%s\\n" "$*" >> {logf}\n')
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
    ok = e.run(shell, CASES[0]["ssh_original_command"], 1000010)
    assert ok.returncode == 0
    bad = e.run(shell, next(c for c in CASES if c["name"] == "forged_mac")["ssh_original_command"], 1000010)
    assert bad.returncode == 126
    text = logf.read_text()
    assert "exec:" in text and "reject:" in text
    for secret in ("/var/log", "-la", "2f7661722f6c6f67", "b5e544e4", "69a96634", "aaaaaaaa"):
        assert secret not in text
