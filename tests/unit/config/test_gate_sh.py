import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.integration
GATE = Path(__file__).resolve().parents[3] / "src/csb/resources/csb-gate.sh"
SHELLS = [s for s in ("dash", "sh") if shutil.which(s)]


def hx(*a):
    return " ".join(x.encode().hex() for x in a)


def run(shell, cmd, conf="mode=enforce\n", tmp=None):
    env = {"PATH": "/usr/bin:/bin", "SSH_ORIGINAL_COMMAND": cmd}
    if conf is not None:
        p = tmp / "gate.conf"
        p.write_text(conf)
        env["CSB_GATE_CONF"] = str(p)
    else:
        env["CSB_GATE_CONF"] = str(tmp / "absent")
    return subprocess.run([shell, str(GATE)], env=env, capture_output=True, text=True, check=False)


@pytest.mark.parametrize("shell", SHELLS)
def test_ping(shell, tmp_path):
    r = run(shell, "csb-gate v1", tmp=tmp_path)
    assert r.returncode == 0 and r.stdout == "csb-gate ok 1\n"


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("cmd", ["ls -la", "csb-gate v1 ; id", "csb-gate v1 6c73;id", "csb-gate v1 6C", "csb-gate v1 6", "", "csb-gate v2 6c73"])
def test_gate_rejects_unencoded_command(shell, cmd, tmp_path):
    r = run(shell, cmd, tmp=tmp_path)
    assert r.returncode == 126 and r.stdout == ""


@pytest.mark.parametrize("shell", SHELLS)
def test_exec_bytes_exact(shell, tmp_path):
    r = run(shell, "csb-gate v1 " + hx("printf", "%s|", "a b;$(id)\n"), tmp=tmp_path)
    assert r.returncode == 0 and r.stdout == "a b;$(id)\n|"


@pytest.mark.parametrize("shell", SHELLS)
def test_deny_and_readonly(shell, tmp_path):
    conf = "mode=readonly\ndeny=rm *\nread=echo *\n"
    assert run(shell, "csb-gate v1 " + hx("echo", "hi"), conf, tmp_path).stdout == "hi\n"
    assert run(shell, "csb-gate v1 " + hx("rm", "-rf", "x"), conf, tmp_path).returncode == 126
    assert run(shell, "csb-gate v1 " + hx("id"), conf, tmp_path).returncode == 126


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("mode", ["enforce", "open"])
def test_enforce_always_denies_read_rules_informational(shell, mode, tmp_path):
    conf = f"mode={mode}\ndeny=rm *\nread=echo *\n"
    assert run(shell, "csb-gate v1 " + hx("rm", "-rf", "x"), conf, tmp_path).returncode == 126  # deny even if local approval bypassed
    assert run(shell, "csb-gate v1 " + hx("printf", "ok"), conf, tmp_path).stdout == "ok"  # not in read=, still allowed (informational)


@pytest.mark.parametrize("shell", SHELLS)
def test_missing_conf_fails_closed(shell, tmp_path):
    for cmd in ("csb-gate v1", "csb-gate v1 " + hx("echo", "x")):
        r = run(shell, cmd, None, tmp_path)
        assert r.returncode == 126 and r.stdout == ""


@pytest.mark.parametrize("shell", SHELLS)
def test_bad_conf_fails_closed(shell, tmp_path):
    assert run(shell, "csb-gate v1 " + hx("echo", "x"), "garbage\n", tmp_path).returncode == 126
