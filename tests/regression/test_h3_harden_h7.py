"""H7 harden: fs_attrs ioctl + idempotent `service harden`."""
from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from csb.adapters import fs_attrs
from csb.adapters import root_checks as rc


def test_h7_fs_attrs_set_get(tmp_path: Path) -> None:
    f = tmp_path / "a"
    f.write_text("x")
    if fs_attrs.is_append_only(f) is None:
        pytest.skip("fs without inode flags")
    try:
        assert fs_attrs.set_append_only(f) is True
    except PermissionError:
        pytest.skip("needs CAP_LINUX_IMMUTABLE")
    try:
        assert fs_attrs.is_append_only(f) is True
    finally:
        fs_attrs.set_append_only(f, False)
    assert fs_attrs.is_append_only(f) is False


def test_h7_harden_idempotent(tmp_path: Path) -> None:
    audit = tmp_path / "st" / "audit.jsonl"
    audit.parent.mkdir()
    for n in ("audit.jsonl", "audit.jsonl.1", "other.txt"):
        (audit.parent / n).write_text("")
    flags: dict[str, bool] = {}
    is_ao = lambda p: flags.get(p.name, False)
    def set_ao(p):
        flags[p.name] = True
        return True
    runs: list[list[str]] = []

    async def run(argv):
        runs.append(argv)
        return 0, "", ""
    kw = {"run": run, "confirm": lambda _p: True, "system_dir": tmp_path / "sd", "pointer": tmp_path / "ptr",
              "wsl_conf": tmp_path / "wsl.conf", "wsl": True, "is_ao": is_ao, "set_ao": set_ao}
    cfg = tmp_path / "cfg.toml"
    r0 = asyncio.run(rc.harden(audit, cfg, "/usr/bin/csb", check=True, **kw))
    assert r0["segments"] == {"audit.jsonl": "unsealed", "audit.jsonl.1": "unsealed"} and not flags and not runs
    r1 = asyncio.run(rc.harden(audit, cfg, "/usr/bin/csb", **kw))
    assert r1["segments"] == {"audit.jsonl": "sealed", "audit.jsonl.1": "sealed"}
    assert (tmp_path / "ptr").read_text() == f"{cfg}\n" and (tmp_path / "sd/csb-audit-seal.path").exists()
    assert "automount" in (tmp_path / "wsl.conf").read_text()
    n = len(runs)
    r2 = asyncio.run(rc.harden(audit, cfg, "/usr/bin/csb", **kw))
    assert set(r2["segments"].values()) == {"already"} and len(runs) == n
    assert r2["seal_units"] and r2["pointer"] and not r2["wsl_pending"]


def test_h7_seal_units_reject_unsafe(tmp_path: Path) -> None:
    from csb.errors import ConfigError
    with pytest.raises(ConfigError):
        rc.render_seal_units(tmp_path, "/bin/a b", tmp_path / "c")
    p, s = rc.render_seal_units(tmp_path, "/bin/csb", tmp_path / "c")
    assert f"PathModified={tmp_path}" in p and "StartLimitIntervalSec=0" in s and "--seal-only" in s
