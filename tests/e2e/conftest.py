"""Runs a docker compose stack once per session; each sim `SCENARIO <name> PASS|FAIL` line becomes one test."""
from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import pytest

from tests.conftest import ROOT, require, require_bin


def run_stack(compose_file: str) -> str:
    docker = require_bin("docker")
    compose = ["-f", str(ROOT / "docker" / compose_file)]
    env = {**os.environ, "COMPOSE_PARALLEL_LIMIT": "1"}
    try:
        subprocess.run([docker, "compose", *compose, "build"], capture_output=True, cwd=ROOT, timeout=1800, check=False, env=env)  # sequential: services share no image
        p = subprocess.run([docker, "compose", *compose, "up", "--abort-on-container-exit", "--exit-code-from", "host"],
                           capture_output=True, text=True, cwd=ROOT, timeout=2400, check=False, env=env)
    finally:
        subprocess.run([docker, "compose", *compose, "down", "-v", "--rmi", "local", "--remove-orphans"],
                       capture_output=True, cwd=ROOT, check=False, env=env)
    log = p.stdout + p.stderr
    if os.environ.get("CSB_E2E_LOG_DIR"):  # keep the full stack log for post-mortems
        (Path(os.environ["CSB_E2E_LOG_DIR"]) / f"{compose_file}.log").write_text(log)
    require("DONE failed=" in log, f"e2e stack {compose_file} did not run to completion:\n" + log[-4000:])
    return log


@pytest.fixture(scope="session")
def e2e_log_runtime() -> str:
    return run_stack("compose.e2e.yml")


@pytest.fixture(scope="session")
def e2e_log_migrate() -> str:
    return run_stack("compose.migrate.yml")


def scenario_results(log: str) -> dict[str, tuple[str, str]]:
    return {m.group(1): (m.group(2), m.group(3)) for m in re.finditer(r"SCENARIO (\w+) (PASS|FAIL) ?(.*)", log)}
