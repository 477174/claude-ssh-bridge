"""Shared test infra. CSB_REQUIRE_ALL=1 turns every 'MISSING:' skip into a failure (CI/e2e)."""
from __future__ import annotations

import os
import shutil
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
REQUIRE_ALL = os.environ.get("CSB_REQUIRE_ALL") == "1"


def require(condition: object, reason: str) -> None:
    """Skip (local) or FAIL (CSB_REQUIRE_ALL=1) when an external binary/container is missing."""
    if condition:
        return
    if REQUIRE_ALL:
        pytest.fail(f"MISSING (CSB_REQUIRE_ALL=1): {reason}", pytrace=False)
    pytest.skip(f"MISSING: {reason}")


def not_applicable(reason: str) -> None:
    """Platform-specific case that can never run here; allowed even with CSB_REQUIRE_ALL=1."""
    pytest.skip(f"N/A: {reason}")


def require_bin(name: str) -> str:
    path = shutil.which(name)
    require(path, f"binary '{name}' not found in PATH")
    return str(path)


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):  # type: ignore[no-untyped-def]
    outcome = yield
    rep = outcome.get_result()
    if REQUIRE_ALL and rep.skipped and not hasattr(rep, "wasxfail"):
        reason = str(rep.longrepr[2]) if isinstance(rep.longrepr, tuple) else str(rep.longrepr)
        if "N/A:" not in reason:
            rep.outcome = "failed"
            rep.longrepr = f"skipped under CSB_REQUIRE_ALL=1: {reason}"


@pytest.fixture(scope="session")
def repo_root() -> Path:
    return ROOT




from tests.fakes.fixtures import sshd_target  # noqa: E402,F401  (session fixture, needs docker)
