"""Read-only prod smoke: wraps `csb doctor --prod --json` (never --fix). Needs CSB_PROD=1 and a real install."""
import json
import os
import subprocess

import pytest

from tests.conftest import require, require_bin

pytestmark = pytest.mark.prod


def _walk(o):
    if isinstance(o, dict):
        for v in o.values():
            yield from _walk(v)
    elif isinstance(o, list):
        for v in o:
            yield from _walk(v)
    else:
        yield o


def run_doctor() -> subprocess.CompletedProcess:
    csb = require_bin("csb")
    cmd = [csb, "--json"]
    if os.environ.get("CSB_CONFIG"):
        cmd += ["--config", os.environ["CSB_CONFIG"]]
    return subprocess.run([*cmd, "doctor", "--prod"], capture_output=True, text=True, timeout=300, check=False)


def test_doctor_prod_no_fail():
    require(os.environ.get("CSB_PROD") == "1", "CSB_PROD=1 not set (prod smoke only on a real install)")
    p = run_doctor()
    doc = json.loads(p.stdout)
    fails = [v for v in _walk(doc) if v == "FAIL"]
    assert p.returncode == 0 and not fails, f"exit={p.returncode} fails={len(fails)}\n{p.stdout[-2000:]}"
