"""Shared test infra. CSB_REQUIRE_ALL=1 turns every 'MISSING:' skip into a failure (CI/e2e)."""
from __future__ import annotations

import os
import shutil
import tempfile
from collections.abc import Iterator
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


@pytest.fixture
def short_tmp() -> Iterator[Path]:
    """Short temp dir under /tmp so AF_UNIX socket paths stay under macOS's 104-byte sun_path limit."""
    with tempfile.TemporaryDirectory(prefix="csb-", dir="/tmp") as d:
        yield Path(d)






@pytest.fixture(autouse=True)
def _isolated_home(request, tmp_path_factory, monkeypatch):  # type: ignore[no-untyped-def]
    """Offline tiers must never touch the real home (csb state defaults to ~/.local/state/csb): HOME = per-test tmp dir."""
    if any(m in request.keywords for m in ("integration", "e2e", "prod")):
        return
    monkeypatch.setenv("HOME", str(tmp_path_factory.mktemp("home")))
    for k in ("XDG_STATE_HOME", "XDG_CONFIG_HOME", "XDG_RUNTIME_DIR", "CSB_CONFIG"):
        monkeypatch.delenv(k, raising=False)
