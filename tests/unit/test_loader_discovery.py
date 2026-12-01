from __future__ import annotations

import os
from pathlib import Path

import pytest

from csb.config.loader import discover_config_path, read_config_pointer
from csb.errors import ConfigError, InsecurePermissionsError

ME = os.geteuid()


def _ptr(tmp_path: Path, target: Path | None, mode: int = 0o644) -> Path:
    p = tmp_path / "config-path"
    p.write_text(f"{target}\n" if target else "")
    p.chmod(mode)
    return p


def test_h11_discovery_order(tmp_path: Path) -> None:
    home = tmp_path / "h"
    user = home / ".config/csb/config.toml"
    sysc = tmp_path / "sys.toml"
    sysc.write_text("")
    ptr = _ptr(tmp_path, sysc)
    kw = {"home": home, "pointer": ptr, "pointer_owner_uid": ME}
    assert discover_config_path(None, {}, **kw) == sysc  # no user config => pointer
    user.parent.mkdir(parents=True)
    user.write_text("")
    assert discover_config_path(None, {}, **kw) == user
    assert discover_config_path(None, {"CSB_CONFIG": "/e.toml"}, **kw) == Path("/e.toml")
    assert discover_config_path(Path("/x.toml"), {"CSB_CONFIG": "/e.toml"}, **kw) == Path("/x.toml")
    assert discover_config_path(None, {"XDG_CONFIG_HOME": str(tmp_path / "xdg")}, **kw) == sysc


def test_h11_discovery_error_lists_paths(tmp_path: Path) -> None:
    with pytest.raises(ConfigError) as e:
        discover_config_path(None, {}, home=tmp_path, pointer=tmp_path / "none", require=True)
    assert str(tmp_path / ".config/csb/config.toml") in str(e.value) and "none" in str(e.value)
    assert discover_config_path(None, {}, home=tmp_path, pointer=tmp_path / "none") == tmp_path / ".config/csb/config.toml"


def test_h11_pointer_validation(tmp_path: Path) -> None:
    tgt = tmp_path / "c.toml"
    tgt.write_text("")
    assert read_config_pointer(_ptr(tmp_path, tgt), owner_uid=ME) == tgt
    assert read_config_pointer(tmp_path / "absent") is None
    with pytest.raises(InsecurePermissionsError):  # not owned by the required uid
        read_config_pointer(_ptr(tmp_path, tgt), owner_uid=ME + 1)
    with pytest.raises(InsecurePermissionsError):  # group/world writable
        read_config_pointer(_ptr(tmp_path, tgt, 0o666), owner_uid=ME)
    for bad in ("rel.toml\n", f"{tgt}\n{tgt}\n", f"{tmp_path}/missing.toml\n", ""):
        p = tmp_path / "bad"
        p.write_text(bad)
        p.chmod(0o644)
        with pytest.raises(ConfigError):
            read_config_pointer(p, owner_uid=ME)
    link = tmp_path / "lnk.toml"
    link.symlink_to(tgt)
    with pytest.raises(ConfigError):
        read_config_pointer(_ptr(tmp_path, link), owner_uid=ME)
    sl = tmp_path / "ptr-link"
    sl.symlink_to(_ptr(tmp_path, tgt))
    with pytest.raises(InsecurePermissionsError):
        read_config_pointer(sl, owner_uid=ME)
