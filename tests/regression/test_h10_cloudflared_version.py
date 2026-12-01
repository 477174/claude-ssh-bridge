"""H10 (WP-D): cloudflared CalVer parse + minimum check; update script guards."""
from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from csb.adapters.tunnel_probe import parse_version, version_problem

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "update-cloudflared.sh"


def test_h10_version_parse_and_min():
    assert parse_version("cloudflared version 2026.11.2 (built 2026-11-01)") == (2026, 11, 2)
    assert parse_version(None) is None and parse_version("garbage") is None
    assert version_problem("2026.11.2", "2026.11.2") is None
    assert version_problem("2026.12.0", "2026.11.2") is None
    assert version_problem("2026.2.9", "2026.11.2")  # numeric, not lexicographic
    assert version_problem("2025.12.9", "2026.11.2")
    assert "cannot determine" in (version_problem(None, "2026.11.2") or "")


def test_h10_update_script_is_posix_sh_and_checksum_mandatory():
    text = SCRIPT.read_text()
    assert text.startswith("#!/bin/sh") and "set -eu" in text
    assert "refusing" in text and "sha256sum -c" in text and ".csb-prev" in text
    assert subprocess.run(["sh", "-n", str(SCRIPT)], check=False).returncode == 0


@pytest.mark.skipif(not hasattr(__import__("os"), "geteuid") or __import__("os").geteuid() == 0, reason="N/A: non-root only")
def test_h10_update_script_refuses_non_root():
    r = subprocess.run(["sh", str(SCRIPT)], capture_output=True, text=True, check=False)
    assert r.returncode != 0 and "root" in r.stderr
