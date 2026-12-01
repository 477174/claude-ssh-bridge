"""ProcessSupervisor contract + unit rendering in tmp dirs; systemctl/launchctl replaced by a recorder."""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from csb.adapters.process_supervisor import (
    ForegroundSupervisor,
    LaunchdSupervisor,
    SystemdUserSupervisor,
)
from csb.errors import ConfigError
from csb.ports import ProcessSupervisor

UNIT = "[Service]\nExecStart=/bin/true\n"


class Recorder:
    def __init__(self, out: str = "", rc: int = 0) -> None:
        self.calls: list[list[str]] = []
        self.out, self.rc = out, rc

    async def __call__(self, argv: list[str]) -> tuple[int, str, str]:
        self.calls.append(argv)
        return self.rc, self.out, "boom" if self.rc else ""


@pytest.fixture(params=["systemd", "launchd", "foreground"])
def sup(request, tmp_path: Path):
    rec = Recorder()
    if request.param == "systemd":
        return SystemdUserSupervisor(tmp_path / "u", rec)
    if request.param == "launchd":
        return LaunchdSupervisor(tmp_path / "a", rec, uid=501)
    return ForegroundSupervisor(tmp_path)


def test_conforms(sup) -> None:
    assert isinstance(sup, ProcessSupervisor)


def test_install_uninstall_roundtrip(sup) -> None:
    p = sup.install("csb", UNIT)
    assert UNIT.splitlines()[-1] in p.read_text() and p.parent.is_dir()
    sup.uninstall("csb")
    assert not p.exists()
    sup.uninstall("csb")  # idempotent


@pytest.mark.parametrize("name", ["../x", "a/b", "", "a b", "x" * 65])
def test_rejects_bad_names(sup, name: str) -> None:
    with pytest.raises(ConfigError):
        sup.install(name, UNIT)


async def test_systemd_commands_and_status(tmp_path: Path) -> None:
    rec = Recorder("ActiveState=active\nMainPID=42\n")
    s = SystemdUserSupervisor(tmp_path, rec)
    await s.start("csb"); await s.stop("csb")
    assert rec.calls[0] == ["systemctl", "--user", "start", "csb.service"]
    assert rec.calls[1] == ["systemctl", "--user", "stop", "csb.service"]
    st = await s.status("csb")
    assert st.running and st.pid == 42
    rec.out = "ActiveState=inactive\nMainPID=0\n"
    st = await s.status("csb")
    assert not st.running and st.pid is None


async def test_launchd_commands_and_status(tmp_path: Path) -> None:
    rec = Recorder("gui/501/csb = {\n\tpid = 77\n}")
    s = LaunchdSupervisor(tmp_path, rec, uid=501)
    await s.start("csb")
    assert rec.calls[0] == ["launchctl", "bootstrap", "gui/501", str(tmp_path / "csb.plist")]
    st = await s.status("csb")
    assert st.running and st.pid == 77
    rec.rc, rec.out = 113, ""
    assert not (await s.status("csb")).running


async def test_foreground_status_via_pidfile(tmp_path: Path) -> None:
    s = ForegroundSupervisor(tmp_path)
    await s.start("csb"); await s.stop("csb")
    assert not (await s.status("csb")).running
    (tmp_path / "csb.pid").write_text(str(os.getpid()))
    st = await s.status("csb")
    assert st.running and st.pid == os.getpid()


def test_systemd_install_is_hardened_and_idempotent(tmp_path: Path) -> None:
    s = SystemdUserSupervisor(tmp_path, Recorder())
    t1 = s.install("csb", UNIT).read_text()
    assert t1.index("[Service]") < t1.index("InaccessiblePaths=") < t1.index("ExecStart")
    assert s.install("csb", t1).read_text() == t1
