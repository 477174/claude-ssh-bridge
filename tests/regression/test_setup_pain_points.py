"""One test per real install pain point of the WSL install log (docs/STUDY-SETUP.md §4, P:). Offline; root-only cases use a real
`nobody` account (N/A without root)."""
from __future__ import annotations

import json
import os
import pwd
import stat
import sys
from pathlib import Path

import pytest

from csb.adapters import root_checks as rc_mod
from csb.adapters.daemon_control import run_as_user
from csb.adapters.host_probe import SystemSetupHost
from csb.adapters.host_provisioner import SystemHostProvisioner
from csb.application.setup_steps.base import ConfigState
from csb.config.generators.service import systemd_unit
from csb.errors import ConfigError, SetupBlockedError
from csb.ports import SetupOptions
from tests.fakes.setup import mutations
from tests.unit.config.conftest import make_cfg
from tests.unit.setup.conftest import Rig

ROOT_ONLY = pytest.mark.skipif(os.geteuid() != 0, reason="N/A: needs root (chown/setuid)")


def _prov(tmp_path: Path, calls: list[list[str]] | None = None, rc: int = 0, **kw) -> SystemHostProvisioner:
    async def run(argv: list[str]) -> tuple[int, str, str]:
        (calls if calls is not None else []).append(argv)
        return rc, "", "boom"
    return SystemHostProvisioner(run=run, require_root=False, root_home=tmp_path / "roothome", meta=tmp_path / "install.json",
                                 pointer=tmp_path / "config-path", opt=tmp_path / "opt", **kw)


# P1 `sudo -n useradd` failed: chicken-and-egg with the placeholder auth. The step needs no config and calls plain useradd.
def test_p1_service_user_plain_useradd_needs_no_config(tmp_path):
    calls: list[list[str]] = []
    p = _prov(tmp_path, calls)
    name = "csbpain" + str(os.getpid())
    with pytest.raises(KeyError):
        pwd.getpwnam(name)
    p.ensure_service_user(name)
    expected_cmd = "sysadminctl" if sys.platform == "darwin" else "useradd"
    assert calls and calls[0][0] == expected_cmd and "sudo" not in calls[0] and name in calls[0]
    assert Rig().step("service_user").needs == ("preflight",)  # no dependency on config / auth


# P2 /root is 0700 so csb cannot exec root's tool: the tree lives in /opt/csb and is verified AS the service user.
def test_p2_install_tree_verified_as_service_user_and_blocks_with_hint(tmp_path, monkeypatch):
    seen: list[list[str]] = []

    async def fake_install(run, spec, opt):
        return str(opt / "bin" / "csb")
    monkeypatch.setattr(rc_mod, "install_tool", fake_install)
    p = _prov(tmp_path)
    p._pw = lambda user, step: pwd.getpwnam("nobody") if os.geteuid() == 0 else pwd.getpwuid(os.geteuid())  # type: ignore[method-assign]
    p._as_user = lambda pw, argv: (seen.append(argv) or (126, "", "Permission denied"))  # type: ignore[method-assign]
    with pytest.raises(SetupBlockedError) as e:
        p.install_tree("csb")
    assert seen == [[str(tmp_path / "opt" / "bin" / "csb"), "--version"]]
    assert "/python" in e.value.details["fix_hint"] and "a+rX" in e.value.details["fix_hint"]


def test_p2_as_user_drops_everything(tmp_path):
    calls: list[list[str]] = []
    p = _prov(tmp_path)
    p._sync = lambda argv, t=60.0, env=None: (calls.append(argv), (0, "", ""))[1]  # type: ignore[method-assign]
    p._as_user(pwd.getpwuid(os.geteuid()), ["true"])
    c = calls[0]
    assert c[0] == "setpriv" and "--no-new-privs" in c and "--bounding-set=-all" in c and "--init-groups" in c


# P3 /etc/csb/install.json and /etc/csb/config-path pointers: root-written, 0644, absolute.
def test_p3_pointers_written_root_readable(tmp_path):
    p = _prov(tmp_path)
    p.write_pointers(Path("/etc/csb/config.toml"), tmp_path / "opt")
    assert json.loads((tmp_path / "install.json").read_text()) == {"exe": str(tmp_path / "opt" / "bin" / "csb")}
    assert (tmp_path / "config-path").read_text() == "/etc/csb/config.toml\n"
    for f in ("install.json", "config-path"):
        assert stat.S_IMODE((tmp_path / f).stat().st_mode) == 0o644
    with pytest.raises(ConfigError):
        p.write_pointers(Path("relative.toml"), tmp_path)


# P4+P5 config is root:<primary gid of the service user> 0640 in a ROOT-owned 0755 dir (Amendment 13: it carries the executor allowlist; the
# executor refuses a config whose dir the service user could write); the group is the user's PRIMARY gid.
@ROOT_ONLY
def test_p4_p5_config_root_owned_primary_gid_0640_in_root_owned_dir(tmp_path):
    pw = pwd.getpwnam("nobody")
    p = SystemHostProvisioner(require_root=False, root_home=tmp_path / "rh", meta=tmp_path / "no-install.json")
    cfg = tmp_path / "etc" / "csb" / "config.toml"
    p.write_config("nobody", cfg, "schema_version = 2\n")
    st, dst = cfg.stat(), cfg.parent.stat()
    assert (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) == (0, pw.pw_gid, 0o640)
    assert (dst.st_uid, stat.S_IMODE(dst.st_mode)) == (0, 0o755)  # NOT the service user's (the old _mkdirs chowned it to the user)


# P6 nothing under /root: config and tunnel credentials refuse root's HOME (also via symlinks).
def test_p6_nothing_under_root_home(tmp_path):
    rh = tmp_path / "roothome"
    rh.mkdir()
    (tmp_path / "link").symlink_to(rh)
    p = _prov(tmp_path)
    for target in (rh / "x", tmp_path / "link" / "x"):
        with pytest.raises(SetupBlockedError):
            p._not_root_home(target, "config")
    p._pw = lambda u, s: pwd.getpwuid(os.geteuid())  # type: ignore[method-assign]
    with pytest.raises(SetupBlockedError):
        p.write_config("csb", rh / ".config" / "csb" / "config.toml", "a = 1\n")
    assert not (rh / ".config").exists()


# P7 sandbox: ProtectHome=tmpfs hides everything but what is bound: config (ro), state dir (rw: holds the credential), /run/csb (executor socket).
def test_p7_unit_binds_config_state_and_executor_socket_and_keeps_dns(tmp_path):
    from csb.adapters.process_supervisor import harden_systemd_unit
    unit = systemd_unit(make_cfg(), "h", exec_path="/opt/csb/bin/csb", config_path=Path("/etc/csb/config.toml"), state_dir=Path("/var/lib/csb"))
    for line in ("BindReadOnlyPaths=/etc/csb/config.toml\n", "BindPaths=/var/lib/csb\n", "BindPaths=/run/csb\n", "ProtectHome=tmpfs"):
        assert line in unit
    h = harden_systemd_unit(unit, resolv_target="/mnt/wsl/resolv.conf")
    assert "BindReadOnlyPaths=/mnt/wsl/resolv.conf" in h and "TemporaryFileSystem=/mnt:ro" in h


# P8 tunnel credentials: see tests/regression/test_h4_tunnel_credential.py (state dir, service-user owned, 0600, source untouched).


# executor units (Amendment 13 §3.8): written once, enabled + socket started; owner must exist; needs config pointer + install meta.
def _unit_prov(tmp_path, monkeypatch, calls):
    from csb.adapters import host_provisioner as hp
    exe = tmp_path / "opt" / "tools" / "csb" / "bin" / "csb"
    exe.parent.mkdir(parents=True)
    exe.write_text("#!/bin/sh\n")
    (exe.parent / "python").write_text("")
    cfg = tmp_path / "etc" / "config.toml"
    cfg.parent.mkdir()
    from csb.application.setup_steps.render import render_config
    cfg.write_text(render_config(None, service_user="csb", hostname="csb.example.org", tunnel_name="t", owner=pwd.getpwuid(os.geteuid()).pw_name,
                                 aliases=["web"]))
    monkeypatch.setattr(hp, "read_config_pointer", lambda _p=None: cfg)
    monkeypatch.setattr(hp, "read_install_exe", lambda _m=None: str(exe))
    sysd = tmp_path / "systemd"
    sysd.mkdir()
    p = _prov(tmp_path, calls, systemd_dir=sysd)
    p._pw = lambda u, s: pwd.getpwuid(os.geteuid())  # type: ignore[method-assign]
    return p, sysd, exe


def test_install_executor_units_writes_enables_starts_and_is_idempotent(tmp_path, monkeypatch):
    calls: list[list[str]] = []
    p, sysd, exe = _unit_prov(tmp_path, monkeypatch, calls)
    owner = pwd.getpwuid(os.geteuid()).pw_name
    p.install_executor_units(owner, "csb")
    sock, svc = (sysd / "csb-executor.socket").read_text(), (sysd / "csb-executor.service").read_text()
    assert f"SocketUser={owner}" in sock and "SocketGroup=csb" in sock and "ListenStream=/run/csb/executor.sock" in sock
    assert f"User={owner}" in svc and f"ExecStart={exe.parent}/python -m csb.adapters.executor_server" in svc
    assert stat.S_IMODE((sysd / "csb-executor.socket").stat().st_mode) == 0o644
    assert calls == [["systemctl", "daemon-reload"], ["systemctl", "enable", "--now", "csb-executor.socket"],
                     ["systemctl", "restart", "csb-executor.socket"]]
    calls.clear()
    p.install_executor_units(owner, "csb")  # unchanged: no restart
    assert calls == [["systemctl", "daemon-reload"], ["systemctl", "enable", "--now", "csb-executor.socket"]]


def test_install_executor_units_blocks_without_owner_or_install(tmp_path, monkeypatch):
    from csb.adapters import host_provisioner as hp
    p, _s, _e = _unit_prov(tmp_path, monkeypatch, [])
    with pytest.raises(SetupBlockedError, match="does not exist"):
        p.install_executor_units("no-such-owner-xyz", "csb")
    monkeypatch.setattr(hp, "read_install_exe", lambda _m=None: None)
    with pytest.raises(SetupBlockedError, match="missing"):
        p.install_executor_units(pwd.getpwuid(os.geteuid()).pw_name, "csb")


def test_install_executor_units_systemctl_failure_is_blocked_with_manual_command(tmp_path, monkeypatch):
    calls: list[list[str]] = []
    p, _s, _e = _unit_prov(tmp_path, monkeypatch, calls)
    p._run = None  # type: ignore[assignment]
    p._sync = lambda argv, t=60.0, env=None: (1, "", "denied")  # type: ignore[method-assign]
    with pytest.raises(SetupBlockedError) as e:
        p.install_executor_units(pwd.getpwuid(os.geteuid()).pw_name, "csb")
    assert "systemctl daemon-reload" in e.value.details["fix_hint"]


# run_as_user: the child really drops to the service user (fork+setuid), files are theirs, the error text (never the args) comes back.
@ROOT_ONLY
def test_run_as_user_real_fork_setuid(tmp_path):
    import shutil
    import tempfile
    d = Path(tempfile.mkdtemp(prefix="csb-rau-"))  # pytest's tmp root is 0700 root: `nobody` could not enter it
    d.chmod(0o777)
    pw = pwd.getpwnam("nobody")
    out = d / "f"

    def child(path: str, secret: str) -> None:
        Path(path).write_text(f"{os.geteuid()}:{os.getegid()}")
        if secret == "boom":
            raise ValueError("bad value")
    run_as_user("nobody", child, str(out), "ok")
    assert out.read_text() == f"{pw.pw_uid}:{pw.pw_gid}" and out.stat().st_uid == pw.pw_uid
    from csb.errors import CsbError
    with pytest.raises(CsbError) as e:
        run_as_user("nobody", child, str(d / "g"), "boom")
    assert "ValueError: bad value" in str(e.value)
    assert os.geteuid() == 0
    shutil.rmtree(d)


async def test_check_mode_mutates_nothing():
    rig = Rig()
    _, ok = await rig.runner.check(rig.ctx(check_only=True))
    assert not ok and mutations(rig.w) == [] and rig.w.config == ConfigState("absent")


# Fresh host: detection runs BEFORE the service user exists; the daemon probe must say "not reachable", not raise.
def test_daemon_probe_without_service_user_is_unreachable(tmp_path):
    from csb.adapters.daemon_control import SocketDaemonControl
    cfg = tmp_path / "config.toml"
    cfg.write_text('[server]\nservice_user = "csb-no-such-user"\n[executor]\nsocket_path = "%s"\n' % (tmp_path / "run" / "executor.sock"))
    assert SocketDaemonControl(cfg).reachable() is False


# `--yes` on a terminal must still ask the TOTP code on the tty, while y/n questions follow --yes and default-No stays No.
def test_yes_on_a_tty_asks_the_code_but_not_confirms():
    import io

    from csb.cli import ui
    from csb.cli.setup_prompter import TtyPrompter
    secrets = iter(["123456"])
    p = TtyPrompter(ui.make_console(io.StringIO(), width=80), ask=lambda q: pytest.fail(f"asked: {q}"), line=lambda q: next(secrets),
                    opts=SetupOptions(assume_yes=True))
    assert p.code("Code", "w") == "123456"
    assert p.confirm("Install?", "plan", True) is True
    assert p.confirm("Pin?", "w", False) is False


# creds path: always the SERVICE USER's state dir (relative config value), an explicit absolute value is honoured.
def _host(cfg, tmp_path):
    import types
    return SystemSetupHost(cfg, probe=types.SimpleNamespace(), daemon=types.SimpleNamespace(), executor=types.SimpleNamespace(),  # type: ignore[arg-type]
                           ssh=types.SimpleNamespace(), meta=tmp_path / "m", pointer=tmp_path / "p")  # type: ignore[arg-type]


def test_creds_path_is_state_relative_unless_absolute(tmp_path, monkeypatch):
    import types
    cfg = tmp_path / "c.toml"
    h = _host(cfg, tmp_path)
    monkeypatch.setattr(pwd, "getpwnam", lambda n: types.SimpleNamespace(pw_dir=str(tmp_path / "home"), pw_uid=1, pw_gid=1))
    cfg.write_text('[tunnel]\ncredentials_file = "tunnel-credentials.json"\n')
    assert h.creds_path("csb", "t") == tmp_path / "home" / ".local/state/csb/tunnel-credentials.json"
    cfg.write_text("")
    assert h.creds_path("csb", "t").name == "tunnel-credentials.json"
    cfg.write_text('[tunnel]\ncredentials_file = "/srv/csb/cred.json"\n')
    assert h.creds_path("csb", "t") == Path("/srv/csb/cred.json")


def test_config_state_v1_is_invalid_with_migrate_hint(tmp_path):
    cfg = tmp_path / "c.toml"
    cfg.write_text('schema_version = 1\n[tunnel]\nhostname = "h.example.org"\n')
    st = _host(cfg, tmp_path).config_state(cfg)
    assert st.status == "invalid" and "csb migrate" in st.detail


@ROOT_ONLY
def test_config_state_requires_root_owner_group_mode_and_root_owned_dir(tmp_path):
    from csb.application.setup_steps.render import render_config
    d = tmp_path / "etc"
    d.mkdir(mode=0o755)
    cfg = d / "config.toml"
    cfg.write_text(render_config(None, service_user="nobody", hostname="csb.example.org", tunnel_name="t", owner="root", aliases=["web"]))
    pw = pwd.getpwnam("nobody")
    h = _host(cfg, tmp_path)
    os.chown(cfg, 0, pw.pw_gid)
    os.chmod(cfg, 0o640)
    assert h.config_state(cfg).status == "ok"
    os.chown(cfg, pw.pw_uid, pw.pw_gid)  # service-user-owned: it could widen the executor allowlist
    assert h.config_state(cfg).status == "bad_perms"
    os.chown(cfg, 0, pw.pw_gid)
    os.chmod(cfg, 0o644)
    assert h.config_state(cfg).status == "bad_perms"
    os.chmod(cfg, 0o640)
    os.chmod(d, 0o775)
    assert h.config_state(cfg).status == "bad_perms"  # a group-writable dir would let the group replace the file
