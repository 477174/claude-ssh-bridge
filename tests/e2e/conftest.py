"""Runs the compose stack once; each sim scenario line becomes one test."""
from __future__ import annotations

import re
import subprocess

import pytest

from tests.conftest import ROOT, require, require_bin

COMPOSE = ["-f", str(ROOT / "docker/compose.e2e.yml")]


@pytest.fixture(scope="session")
def e2e_log() -> str:
    docker = require_bin("docker")
    p = subprocess.run([docker, "compose", *COMPOSE, "up", "--build", "--abort-on-container-exit",
                        "--exit-code-from", "mcp-sim"], capture_output=True, text=True, cwd=ROOT, timeout=1500, check=False)
    log = p.stdout + p.stderr
    subprocess.run([docker, "compose", *COMPOSE, "down", "-v", "--remove-orphans"], capture_output=True, cwd=ROOT, check=False)
    require("DONE failed=" in log, "e2e stack did not run scenarios to completion:\n" + log[-3000:])
    return log


def scenario_results(log: str) -> dict[str, tuple[str, str]]:
    return {m.group(1): (m.group(2), m.group(3)) for m in re.finditer(r"SCENARIO (\w+) (PASS|FAIL) ?(.*)", log)}
