"""Host adapters (WP-B): parsers + ownership/no-/root rules, tmp dirs only, no privileges."""
from __future__ import annotations

import base64
import json
import os
from pathlib import Path

import pytest

from csb.adapters.host_probe import (
    SystemHostProbe,
    _key_pairs,
    parse_cert_pem,
    parse_tunnel_list,
    ssh_host_names,
)
from csb.adapters.host_provisioner import SystemHostProvisioner
from csb.errors import SetupBlockedError
from csb.ports import HostProbe, HostProvisioner


def test_ports_conform(tmp_path):
    assert isinstance(SystemHostProbe(owner_home=tmp_path, root_home=tmp_path), HostProbe)
    assert isinstance(SystemHostProvisioner(require_root=False), HostProvisioner)


def test_cert_pem_and_tunnels(tmp_path):
    blob = base64.b64encode(json.dumps({"zoneID": "z", "apiToken": "t"}).encode()).decode()
    pem = f"-----BEGIN ARGO TUNNEL TOKEN-----\n{blob}\n-----END ARGO TUNNEL TOKEN-----\n"
    assert parse_cert_pem(pem) == {"zoneID": "z", "apiToken": "t"} and parse_cert_pem("x") is None
    (tmp_path / "a1.json").write_text("{}")
    rows = json.dumps([{"id": "a1", "name": "n1"}, {"id": "b2", "name": "n2"}, {"id": "c3", "name": "d", "deleted_at": "2024-01-01"}])
    assert parse_tunnel_list(rows, tmp_path) == (("n1", "a1", tmp_path / "a1.json"), ("n2", "b2", None))


def test_ssh_hosts_skip_wildcards_follow_include(tmp_path):
    (tmp_path / "inc").write_text("Host c\n")
    (tmp_path / "config").write_text("Host a b *\n  User x\nHost !n d\nInclude inc\n")
    assert ssh_host_names(tmp_path / "config") == ["a", "b", "c"]


def test_key_pairs():
    assert _key_pairs("# c\nh ssh-ed25519 AAAA\n|1|x|y ssh-rsa BBBB\n") == {("ssh-ed25519", "AAAA"), ("ssh-rsa", "BBBB")}


def test_nothing_under_root_home(tmp_path):
    p = SystemHostProvisioner(require_root=False, root_home=tmp_path / "rh")
    with pytest.raises(SetupBlockedError):
        p._not_root_home(tmp_path / "rh" / ".config" / "csb", "config")
    p._not_root_home(tmp_path / "other", "config")


@pytest.mark.skipif(os.geteuid() != 0, reason="chown needs root")
def test_config_owner_mode(tmp_path):
    import pwd
    pw = pwd.getpwnam("nobody")
    p = SystemHostProvisioner(require_root=False, root_home=Path("/root"), meta=tmp_path / "no-install.json")
    p.write_config("nobody", tmp_path / "d" / "config.toml", "a = 1\n")
    st = (tmp_path / "d" / "config.toml").stat()
    assert (st.st_uid, st.st_gid, st.st_mode & 0o777) == (0, pw.pw_gid, 0o640)
    assert (tmp_path / "d").stat().st_uid == pw.pw_uid
