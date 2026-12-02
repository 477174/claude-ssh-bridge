"""H3: unit hardening, WSL snippet, root doctor checks."""
from __future__ import annotations

import asyncio
from pathlib import Path

from csb.adapters import root_checks as rc
from csb.adapters import wsl
from csb.adapters.process_supervisor import SystemdUserSupervisor, harden_systemd_unit

UNIT = "[Unit]\nDescription=x\n\n[Service]\nExecStart=/bin/true\nNoNewPrivileges=yes\n"


def test_h3_unit_has_inaccessible_mnt_and_filters() -> None:
    t = harden_systemd_unit(UNIT)
    for need in ("InaccessiblePaths=-/mnt -/media", "UMask=0077", "SystemCallArchitectures=native",
                 "SystemCallFilter=@system-service", "SystemCallFilter=~@privileged", "ProtectKernelTunables=yes",
                 "PrivateDevices=yes", "RestrictNamespaces=yes", "ProtectProc=invisible", "MemoryDenyWriteExecute=yes",
                 "RuntimeDirectory=csb", "RuntimeDirectoryMode=0700", "ExecStopPost=-/usr/bin/find %t/csb"):
        assert need in t
    assert t.count("NoNewPrivileges=yes") == 1
    assert harden_systemd_unit(t) == t
    assert "MemoryDenyWriteExecute" not in harden_systemd_unit(UNIT, mdwe=False)
    assert "$(" not in t and "sh -c" not in t


def test_h3_supervisor_install_writes_hardened(tmp_path: Path) -> None:
    async def r(argv):  # pragma: no cover
        return 0, "", ""
    assert "InaccessiblePaths=" in SystemdUserSupervisor(tmp_path, r).install("csb", UNIT).read_text()


def test_h3_wsl_snippet_render() -> None:
    s = wsl.render_snippet()
    assert 'options="metadata,umask=077,fmask=177"' in s and "[interop]\nenabled=false" in s and "appendWindowsPath=false" in s
    assert "[automount]\nenabled=false" in wsl.render_snippet(disable_automount=True)
    merged = wsl.merge_wsl_conf("[boot]\nsystemd=true\n", s)
    assert "systemd=true" in merged and wsl.merge_wsl_conf(merged, s) == merged
    assert wsl.is_wsl("Linux version 5 microsoft-standard", False) and not wsl.is_wsl("Linux", False)


def _runner(rc_: int, out: str = ""):
    calls: list[list[str]] = []

    async def run(argv):
        calls.append(argv)
        return rc_, out, ""
    return run, calls


def test_h3_doctor_mnt_writable_warns_only_when_unit_does_not_hide_mnt() -> None:
    run, calls = _runner(0)
    c = asyncio.run(rc.check_mnt_writable(run, "csb"))
    assert c.status == "warn" and "/mnt/c" in c.detail
    assert calls[0][0] == "setpriv" and "--reuid=csb" in calls[0] and calls[0][-3:] == ["test", "-w", "/mnt/c"]
    assert asyncio.run(rc.check_mnt_writable(_runner(1)[0], "csb")).status == "ok"
    assert asyncio.run(rc.check_mnt_writable(_runner(127)[0], "csb")).status == "skip"


def test_h3_doctor_mnt_hidden_by_unit_is_ok_without_probe() -> None:
    run, calls = _runner(0)  # daemon-side /mnt is writable from outside the sandbox: must NOT fail
    c = asyncio.run(rc.check_mnt_writable(run, "csb", hidden=True))
    assert c.status == "ok" and "hidden from the daemon by the unit sandbox" in c.detail and calls == []
    assert rc.unit_hides_mnt("InaccessiblePaths=-/mnt -/media") and rc.unit_hides_mnt("TemporaryFileSystem=/mnt:ro")
    assert not rc.unit_hides_mnt("[Service]")


def test_h3_unit_text_and_exposure_checks() -> None:
    assert rc.check_unit_text("InaccessiblePaths=-/mnt").status == "ok"
    assert rc.check_unit_text("[Service]").status == "warn"
    out = "→ Overall exposure level for csb.service: 6.1 MEDIUM"
    assert asyncio.run(rc.check_exposure(_runner(0, out)[0], "csb.service")).status == "warn"
    assert asyncio.run(rc.check_exposure(_runner(0, out.replace("6.1", "2.0"))[0], "csb.service")).status == "ok"
    assert asyncio.run(rc.check_exposure(_runner(1)[0], "csb.service")).status == "skip"
    assert rc.skipped("x").status == "skip"


def test_d3_wsl_resolv_conf_symlink_into_mnt_stays_reachable() -> None:
    t = harden_systemd_unit(UNIT, resolv_target="/mnt/wsl/resolv.conf")
    assert "InaccessiblePaths=-/media -/usr/lib/wsl" in t and "-/mnt" not in t
    assert "TemporaryFileSystem=/mnt:ro" in t and "BindReadOnlyPaths=/mnt/wsl/resolv.conf" in t
    assert harden_systemd_unit(t, resolv_target="/mnt/wsl/resolv.conf") == t
    assert "TemporaryFileSystem" not in harden_systemd_unit(UNIT, resolv_target=None)
