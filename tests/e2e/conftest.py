"""Runs the compose stack once; each sim scenario line becomes one test."""
from __future__ import annotations

import os
import re
import subprocess

import pytest

from tests.conftest import ROOT, require, require_bin

COMPOSE = ["-f", str(ROOT / "docker/compose.e2e.yml")]


PROFILES = ("oidc", "builtin")


def active_profiles() -> list[str]:
    """CSB_E2E_PROFILE selects one (CI matrix); unset = both, sequentially."""
    sel = os.environ.get("CSB_E2E_PROFILE")
    if sel:
        assert sel in PROFILES, sel
        return [sel]
    return list(PROFILES)


def _run(profile: str) -> str:
    if profile not in active_profiles():
        pytest.skip(f"profile {profile} not selected")
    docker = require_bin("docker")
    env = {**os.environ, "CSB_E2E_PROFILE": profile}
    p = subprocess.run([docker, "compose", *COMPOSE, "up", "--build", "--abort-on-container-exit",
                        "--exit-code-from", "mcp-sim"], capture_output=True, text=True, cwd=ROOT, timeout=1500, check=False, env=env)
    log = p.stdout + p.stderr
    subprocess.run([docker, "compose", *COMPOSE, "down", "-v", "--remove-orphans"], capture_output=True, cwd=ROOT, check=False, env=env)
    require("DONE failed=" in log, "e2e stack did not run scenarios to completion:\n" + log[-3000:])
    return log


@pytest.fixture(scope="session")
def e2e_log_oidc() -> str:
    return _run("oidc")


@pytest.fixture(scope="session")
def e2e_log_builtin() -> str:
    return _run("builtin")


def scenario_results(log: str) -> dict[str, tuple[str, str]]:
    return {m.group(1): (m.group(2), m.group(3)) for m in re.finditer(r"SCENARIO (\w+) (PASS|FAIL) ?(.*)", log)}
