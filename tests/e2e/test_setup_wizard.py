"""`csb setup` end to end. (a) pty run of the real wizard (run_setup + TtyPrompter + SetupRunner) against the fake host world;
(b) docker: `csb setup --yes ...` in the csb container against the sshd targets (docker/compose.setup.yml, docker/setup-sim/scenario.py)."""
from __future__ import annotations

import os
import pickle
import pty
import re
import select
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from tests.conftest import ROOT, require_bin
from tests.fakes.setup import MUTATING

pytestmark = pytest.mark.e2e
PASS = "correct horse battery staple"
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


class PtyRun:
    """Spawn argv on a pty; `expect(regex, send)` waits for a prompt and answers; output is kept for assertions."""

    def __init__(self, argv: list[str], timeout: float = 60.0) -> None:
        self.timeout = timeout
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.chdir(ROOT)
            os.environ.update(PYTHONPATH=str(ROOT), COLUMNS="120", NO_COLOR="1", TERM="dumb")
            os.execv(argv[0], argv)
        self.out = ""
        self._pos = 0

    def _read(self, wait: float) -> bool:
        r, _, _ = select.select([self.fd], [], [], wait)
        if not r:
            return True
        try:
            d = os.read(self.fd, 4096)
        except OSError:
            return False
        if not d:
            return False
        self.out += ANSI.sub("", d.decode(errors="replace")).replace("\r", "")
        return True

    def expect(self, pattern: str, send: str | None = None) -> None:
        end = time.time() + self.timeout
        rx = re.compile(pattern)
        while time.time() < end:
            m = rx.search(self.out, self._pos)
            if m:
                self._pos = m.end()
                if send is not None:
                    os.write(self.fd, (send + "\n").encode())
                return
            if not self._read(0.2):
                break
        raise AssertionError(f"timeout waiting for {pattern!r}; output:\n{self.out[-2500:]}")

    def kill(self) -> None:
        os.kill(self.pid, signal.SIGKILL)
        self.finish()

    def finish(self) -> int:
        end = time.time() + self.timeout
        while time.time() < end and self._read(0.2):
            pass
        _, st = os.waitpid(self.pid, 0)
        os.close(self.fd)
        return os.waitstatus_to_exitcode(st)


def wizard(state: Path, *flags: str) -> PtyRun:
    return PtyRun([sys.executable, "-m", "tests.e2e._wizard_driver", str(state), *flags])


def world(state: Path):
    return pickle.loads(state.read_bytes())


def answer_all(p: PtyRun, *, consent: str = "y", skip: tuple[str, ...] = ()) -> None:
    """Answer the six wizard questions in prompt order; `skip` = question ids already done in a resumed run."""
    if "aliases" not in skip:
        p.expect(r"Aliases to expose to the bridge", None)
        p.expect(r"comma-separated.*\]: ", "web,db")
    if "hostname" not in skip:
        p.expect(r"Public hostname \[csb-alice\.example\.com\]: ", "")
    if "vault" not in skip:
        p.expect(r"Choose the unlock passphrase: ", PASS)
        p.expect(r"Choose the unlock passphrase \(again\): ", PASS)
    if "totp" not in skip:
        p.expect(r"Scan with your authenticator app")
        p.expect(r"6-digit code from your authenticator \(6 digits\): ", "123456")
    for a in ("web", "db"):
        if "targets" not in skip:
            p.expect(rf"Install on {a}\? \[Y/n\] ", "")
    p.expect(r"Add the connector in Claude Desktop")
    p.expect(r"Waiting for the MCP client to connect")
    p.expect(r"Approve Claude Desktop from 203\.0\.113\.5\? \[y/N\] ", consent)


def test_full_wizard_six_questions(tmp_path):
    st = tmp_path / "w.pkl"
    p = wizard(st)
    answer_all(p)
    assert p.finish() == 0, p.out[-2000:]
    w = world(st)
    assert w.user and w.install and w.unit and w.totp and w.keys and w.dns and w.grants and w.installed == {"web", "db"}
    assert PASS not in p.out and "123456" not in p.out  # secrets are never echoed
    assert "csb on" in p.out and "csb pending --watch" in p.out and "https://csb-alice.example.com/mcp" in p.out
    assert ("write_config" in [c[0] for c in w.calls]) and ("decide_consent", "req-1", True) in w.calls


def test_consent_default_is_no(tmp_path):
    st = tmp_path / "w.pkl"
    p = wizard(st)
    answer_all(p, consent="")
    assert p.finish() == 0 and not world(st).grants


@pytest.mark.parametrize("boundary,skip", [("config", ("aliases", "hostname")), ("daemon", ("aliases", "hostname", "vault")),
                                           ("totp", ("aliases", "hostname", "vault", "totp"))])
def test_resume_after_kill(tmp_path, boundary, skip):
    st = tmp_path / "w.pkl"
    p = PtyRun([sys.executable, "-m", "tests.e2e._wizard_driver", str(st)])
    # first run: answer in order until the boundary line prints, then SIGKILL
    steps = [("aliases", lambda: (p.expect(r"Aliases to expose to the bridge"), p.expect(r"comma-separated.*\]: ", "web,db"))),
             ("hostname", lambda: p.expect(r"Public hostname \[[^\]]*\]: ", "")),
             ("vault", lambda: (p.expect(r"Choose the unlock passphrase: ", PASS), p.expect(r"\(again\): ", PASS))),
             ("totp", lambda: (p.expect(r"Scan with your authenticator"), p.expect(r"\(6 digits\): ", "123456")))]
    for name, act in steps:
        if name == "totp" and boundary != "totp":
            break
        if name == "vault" and boundary == "config":
            break
        act()
        if name == "hostname" and boundary == "config":
            break
    p.expect(rf"{boundary}: done \(changed\)")
    p.kill()
    mid = world(st)
    assert not mid.grants
    q = wizard(st)
    answer_all(q, skip=skip)
    assert q.finish() == 0, q.out[-2000:]
    w = world(st)
    assert w.grants and w.installed == {"web", "db"}
    done_once = [c[0] for c in w.calls if c[0] in ("ensure_service_user", "install_tree")]
    assert done_once == ["ensure_service_user", "install_tree"]  # steps finished before the kill are not redone


def test_check_is_read_only_then_second_run_noop(tmp_path):
    st = tmp_path / "w.pkl"
    p = wizard(st, "--check")
    assert p.finish() == 1 and "pending" in p.out
    assert not st.exists() or not [c for c in world(st).calls if c[0] in MUTATING]
    p = wizard(st)
    answer_all(p)
    assert p.finish() == 0
    n = len(world(st).calls)
    p = wizard(st, "--check")
    assert p.finish() == 0 and "pending" not in p.out
    p = wizard(st)  # nothing left to ask; nothing mutates
    assert p.finish() == 0, p.out[-1500:]
    assert [c for c in world(st).calls[n:] if c[0] in MUTATING] == []


def test_non_root_refused(tmp_path):
    p = wizard(tmp_path / "w.pkl", "--non-root")
    assert p.finish() == 1 and "sudo csb setup" in p.out and not (tmp_path / "w.pkl").exists()


# ---- (b) docker -------------------------------------------------------------------------------------------------------------------
SETUP_COMPOSE = ["-f", str(ROOT / "docker/compose.setup.yml")]


def test_docker_setup_wizard_reaches_done_and_exec_works():
    docker = require_bin("docker")
    env = {**os.environ, "COMPOSE_PARALLEL_LIMIT": "1"}  # two services share one Dockerfile: parallel builds race on the image name
    try:
        b = subprocess.run([docker, "compose", *SETUP_COMPOSE, "build"], capture_output=True, text=True, cwd=ROOT, timeout=900, check=False, env=env)
        assert b.returncode == 0, (b.stdout + b.stderr)[-3000:]
        p = subprocess.run([docker, "compose", *SETUP_COMPOSE, "up", "--build", "--abort-on-container-exit", "--exit-code-from", "setup-sim"],
                           capture_output=True, text=True, cwd=ROOT, timeout=1500, check=False, env=env)
    finally:
        subprocess.run([docker, "compose", *SETUP_COMPOSE, "down", "-v", "--rmi", "local", "--remove-orphans"],
                       capture_output=True, cwd=ROOT, check=False, env=env)
    log = p.stdout + p.stderr
    assert "SETUP_SCENARIO" in log, "setup scenario did not run:\n" + log[-3000:]
    assert "SETUP_SCENARIO wizard_done PASS" in log, log[-6000:]
    for n in ("second_run_check", "second_run_noop"):
        assert f"SETUP_SCENARIO {n} PASS" in log, log[-4000:]
    assert "SETUP_SCENARIO exec_via_bridge PASS" in log, log[-4000:]
