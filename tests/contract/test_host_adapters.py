"""Host adapters (WP-B): parsers + ownership/no-/root rules, tmp dirs only, no privileges."""
from __future__ import annotations

import base64
import json
import os
from pathlib import Path

import pytest

from csb.adapters.host_probe import (
    SystemHostProbe,
    SystemSetupHost,
    parse_cert_pem,
    parse_tunnel_list,
    ssh_host_names,
)
from csb.adapters.host_provisioner import SystemHostProvisioner
from csb.adapters.legacy_cleaner import SystemLegacyCleaner
from csb.errors import CsbError, SetupBlockedError, SshError
from csb.ports import (
    ExecutorStatus,
    HostProbe,
    HostProvisioner,
    LegacyCleaner,
    LegacyInventory,
    SetupHost,
    SshResult,
)
from tests.fakes.ports import FakeClock


def test_ports_conform(tmp_path):
    assert isinstance(SystemHostProbe(owner_home=tmp_path, root_home=tmp_path), HostProbe)
    assert isinstance(SystemHostProvisioner(require_root=False), HostProvisioner)
    assert isinstance(SystemLegacyCleaner(lambda _o: None, FakeClock()), LegacyCleaner)  # type: ignore[arg-type,return-value]
    assert isinstance(_host(tmp_path), SetupHost)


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
    assert (tmp_path / "d").stat().st_uid == 0 and (tmp_path / "d").stat().st_mode & 0o022 == 0  # root-owned dir (executor requirement)


# ---- SetupHost: executor-facing acting calls ------------------------------------------------------------------------
class FakeExec:
    def __init__(self, on=False, status_fails=False):
        self.on, self.log, self.status_fails = on, [], status_fails

    async def status(self):
        if self.status_fails:
            from csb.errors import ExecutorUnavailableError
            raise ExecutorUnavailableError("down")
        return ExecutorStatus(self.on, None, ("web",), 0)

    async def set_on(self, on, *, reason):
        self.log.append(("set_on", on))
        self.on = on


class FakeSsh:
    def __init__(self, ex, exit_status=0, raises=None):
        self.ex, self.exit_status, self.raises, self.seen_on = ex, exit_status, raises, []

    async def probe(self, alias):
        self.seen_on.append(self.ex.on)
        if self.raises:
            raise self.raises
        return SshResult(self.exit_status, "", "", False, 1)


class FakeDaemon:
    def __init__(self):
        self.ops = []

    async def op(self, name, args=None):
        self.ops.append(name)
        return {"sessions": {"count": 2}}


def _host(tmp_path, ex=None, ssh=None, daemon=None):
    return SystemSetupHost(tmp_path / "c.toml", probe=None, daemon=daemon or FakeDaemon(), executor=ex or FakeExec(),  # type: ignore[arg-type]
                           ssh=ssh or FakeSsh(ex or FakeExec()), meta=tmp_path / "m", pointer=tmp_path / "p")


async def test_alias_test_turns_executor_on_temporarily_and_restores_off(tmp_path):
    ex = FakeExec(on=False)
    ssh = FakeSsh(ex)
    assert await _host(tmp_path, ex, ssh).alias_test("web") is True
    assert ssh.seen_on == [True] and ex.log == [("set_on", True), ("set_on", False)] and ex.on is False


async def test_alias_test_leaves_an_already_on_executor_alone(tmp_path):
    ex = FakeExec(on=True)
    assert await _host(tmp_path, ex, FakeSsh(ex)).alias_test("web") is True
    assert ex.log == [] and ex.on is True


@pytest.mark.parametrize("kw", [{"exit_status": 255}, {"raises": SshError("host key")}])
async def test_alias_test_failure_is_false_and_still_restores(tmp_path, kw):
    ex = FakeExec(on=False)
    assert await _host(tmp_path, ex, FakeSsh(ex, **kw)).alias_test("web") is False
    assert ex.on is False and ex.log[-1] == ("set_on", False)


async def test_alias_test_executor_unreachable_is_false_and_never_turns_on(tmp_path):
    ex = FakeExec(status_fails=True)
    assert await _host(tmp_path, ex, FakeSsh(ex)).alias_test("web") is False and ex.log == []
    assert await _host(tmp_path, ex).executor_on() is False


async def test_set_bridge_moves_executor_and_daemon_together_and_has_grants(tmp_path):
    ex, d = FakeExec(), FakeDaemon()
    h = _host(tmp_path, ex, daemon=d)
    await h.set_bridge(True)
    await h.set_bridge(False)
    assert ex.log == [("set_on", True), ("set_on", False)] and d.ops == ["on", "off"]
    assert await h.has_grants() is True


def test_owner_is_flag_then_sudo_user_then_invoker(tmp_path, monkeypatch):
    h = _host(tmp_path)
    monkeypatch.setenv("SUDO_USER", "alice")
    assert h.owner_name() == "alice"
    h2 = SystemSetupHost(tmp_path / "c.toml", probe=None, daemon=FakeDaemon(), executor=FakeExec(), ssh=FakeSsh(FakeExec()),  # type: ignore[arg-type]
                         owner="bob", meta=tmp_path / "m", pointer=tmp_path / "p")
    assert h2.owner_name() == "bob"
    monkeypatch.delenv("SUDO_USER")
    assert h.owner_name() == __import__("pwd").getpwuid(os.geteuid()).pw_name  # root on a root-only machine


def test_unit_ready_needs_daemon_and_executor_units(tmp_path, monkeypatch):
    import types
    home = tmp_path / "home"
    (home / ".config/systemd/user/default.target.wants").mkdir(parents=True)
    (home / ".config/systemd/user/csb.service").write_text("")
    (home / ".config/systemd/user/default.target.wants/csb.service").write_text("")
    monkeypatch.setattr("csb.adapters.host_probe.pwd.getpwnam", lambda n: types.SimpleNamespace(pw_dir=str(home)))
    sysd = tmp_path / "sysd"
    (sysd / "sockets.target.wants").mkdir(parents=True)
    h = SystemSetupHost(tmp_path / "c.toml", probe=None, daemon=FakeDaemon(), executor=FakeExec(), ssh=FakeSsh(FakeExec()),  # type: ignore[arg-type]
                        meta=tmp_path / "m", pointer=tmp_path / "p", systemd_dir=sysd, linger_dir=tmp_path / "linger")
    (tmp_path / "linger").mkdir()
    (tmp_path / "linger" / "csb").write_text("")
    assert h.unit_ready() is False  # executor units missing
    (sysd / "csb-executor.socket").write_text("")
    (sysd / "csb-executor.service").write_text("")
    assert h.unit_ready() is False  # socket not enabled
    (sysd / "sockets.target.wants/csb-executor.socket").write_text("")
    assert h.unit_ready() is True


def test_legacy_found_is_read_only_and_empty_on_a_clean_host(tmp_path):
    (tmp_path / "c.toml").write_text('[server]\nservice_user = "csb-nonexistent-user"\n')  # never scan a real service user's home
    h = _host(tmp_path)
    inv = h.legacy_found()
    assert isinstance(inv, LegacyInventory) and not (inv.targets or inv.local_paths or inv.old_config)


_ = CsbError
