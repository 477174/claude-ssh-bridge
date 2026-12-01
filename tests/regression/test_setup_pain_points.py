"""One test per real install pain point of the WSL install log (docs/STUDY-SETUP.md §4, P:). Offline; root-only cases use a real
`nobody` account (N/A without root)."""
from __future__ import annotations

import json
import os
import pwd
import stat
from pathlib import Path

import pytest

from csb.adapters import root_checks as rc_mod
from csb.adapters.daemon_control import run_as_user
from csb.adapters.host_probe import SystemSetupHost
from csb.adapters.host_provisioner import SystemHostProvisioner
from csb.application.setup_steps.base import ConfigState
from csb.config.generators.service import systemd_unit
from csb.config.schema import Config
from csb.errors import ConfigError, SetupBlockedError
from csb.ports import PendingConsent, SetupOptions
from tests.fakes.setup import FakeSetupPrompter, mutations
from tests.unit.setup.conftest import Rig

ROOT_ONLY = pytest.mark.skipif(os.geteuid() != 0, reason="N/A: needs root (chown/setuid)")


def _prov(tmp_path: Path, calls: list[list[str]] | None = None, rc: int = 0, **kw) -> SystemHostProvisioner:
    async def run(argv: list[str]) -> tuple[int, str, str]:
        (calls if calls is not None else []).append(argv)
        return rc, "", "boom"
    return SystemHostProvisioner(run=run, require_root=False, root_home=tmp_path / "roothome", meta=tmp_path / "install.json",
                                 pointer=tmp_path / "config-path", opt=tmp_path / "opt", **kw)


async def _run(rig: Rig, **opts):
    return await rig.runner.run(rig.ctx(**opts))


# P1 `sudo -n useradd` failed: chicken-and-egg with the placeholder auth. The step needs no config and calls plain useradd.
def test_p1_service_user_plain_useradd_needs_no_config(tmp_path):
    calls: list[list[str]] = []
    p = _prov(tmp_path, calls)
    name = "csbpain" + str(os.getpid())
    with pytest.raises(KeyError):
        pwd.getpwnam(name)
    p.ensure_service_user(name)
    assert calls and calls[0][0] == "useradd" and "sudo" not in calls[0] and name in calls[0]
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


# P4+P5 config is root:<primary gid of the service user> 0640 (loader refuses csb-owned; root `config set` refused key-owner);
# the group is the user's PRIMARY gid, not a group named like the user.
@ROOT_ONLY
def test_p4_p5_config_root_owned_primary_gid_0640(tmp_path):
    pw = pwd.getpwnam("nobody")
    p = SystemHostProvisioner(require_root=False, root_home=tmp_path / "rh", meta=tmp_path / "no-install.json")
    cfg = tmp_path / "etc" / "csb" / "config.toml"
    cfg.parent.mkdir(parents=True)
    p.write_config("nobody", cfg, "schema_version = 1\n")
    st = cfg.stat()
    assert (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) == (0, pw.pw_gid, 0o640)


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


# P7 sandbox: with ProtectHome=tmpfs the credentials and config must be bind-mounted; WSL resolv.conf under /mnt stays reachable.
def test_p7_unit_binds_creds_and_config_and_keeps_dns(tmp_path):
    from csb.adapters.process_supervisor import harden_systemd_unit
    cfg = Config.model_validate({"schema_version": 1, "auth": {"provider": "builtin"}, "tunnel": {"provider": "cloudflare", "name": "t", "hostname": "csb.example.com",
                                                                  "credentials_file": "/var/lib/csb/c.json"}})
    unit = systemd_unit(cfg, "h", exec_path="/opt/csb/bin/csb", config_path=Path("/etc/csb/config.toml"), state_dir=Path("/var/lib/csb"))
    assert "BindReadOnlyPaths=/etc/csb/config.toml /var/lib/csb/c.json" in unit and "ProtectHome=tmpfs" in unit
    h = harden_systemd_unit(unit, resolv_target="/mnt/wsl/resolv.conf")
    assert "BindReadOnlyPaths=/mnt/wsl/resolv.conf" in h and "TemporaryFileSystem=/mnt:ro" in h


# P8 tunnel credentials: copied into the service user's state 0600 owned by it; the source is never touched; nothing in /root.
@ROOT_ONLY
def test_p8_credentials_copied_0600_source_untouched(tmp_path):
    pw = pwd.getpwnam("nobody")
    src = tmp_path / "src.json"
    src.write_text(json.dumps({"TunnelID": "tid-1", "AccountTag": "a", "TunnelSecret": "s"}))
    before = (src.read_bytes(), src.stat().st_mtime_ns)
    home = tmp_path / "home"
    home.mkdir()
    os.chmod(home, 0o755)
    os.chown(home, pw.pw_uid, pw.pw_gid)
    p = _prov(tmp_path)
    import types
    p._pw = lambda u, s: types.SimpleNamespace(pw_name=pw.pw_name, pw_uid=pw.pw_uid, pw_gid=pw.pw_gid, pw_dir=str(home))  # type: ignore[method-assign]
    dest = p.copy_tunnel_credentials(src, "nobody")
    st = dest.stat()
    assert dest.parent == home / ".local" / "state" / "csb"
    assert (st.st_uid, stat.S_IMODE(st.st_mode)) == (pw.pw_uid, 0o600) and (src.read_bytes(), src.stat().st_mtime_ns) == before


# P9 egress changed (45.x -> 138.x => doctor FAIL): the egress step re-pins `from=` to the CURRENT egress IP.
async def test_p9_egress_repinned_to_current_ip():
    rig = Rig()
    await _run(rig)
    assert rig.step("egress")  # runs inside the full pass
    rig.w.egress = "203.0.113.77"
    st = await rig.step("egress").detect(rig.ctx())
    assert st.status == "pending" and "203.0.113.77" in st.detail
    await rig.step("egress").run(rig.ctx())
    cfg = rig.w.config.cfg
    assert all(tuple(a.egress_cidrs) == ("203.0.113.77/32",) for a in cfg.aliases.values())
    assert (await rig.step("egress").detect(rig.ctx())).status == "done"


# P10 host key pin: match pins silently; mismatch/unknown ask (default No); `--yes` never pins.
@pytest.mark.parametrize("status", ["mismatch", "unknown"])
async def test_p10_host_key_never_pinned_by_yes_and_default_no(status):
    rig = Rig(opts=SetupOptions(aliases=("web",), hostname="csb.example.com", tunnel_name="t1", assume_yes=True))
    rig.w.hostkey_status = status
    with pytest.raises(SetupBlockedError) as e:
        await _run(rig)
    assert e.value.details["step"] == "hostkeys" and not any(q.startswith("Pin") for _, q in rig.prompter.calls)
    assert ("write_config",) not in [c[:1] for c in rig.w.calls]
    rig2 = Rig(prompter=FakeSetupPrompter())  # default answer = No
    rig2.w.hostkey_status = status
    with pytest.raises(SetupBlockedError):
        await _run(rig2)
    assert any(k == "confirm" and q.startswith(f"Pin {status} host key") for k, q in rig2.prompter.calls)


async def test_p10_matching_host_key_pins_silently():
    rig = Rig()
    await _run(rig)
    assert not any(q.startswith("Pin") for _, q in rig.prompter.calls)
    assert all(a.host_key for a in rig.w.config.cfg.aliases.values())


# P11 target install needs root's ssh context AND an UNLOCKED daemon: targets run after daemon+keys; the install is delegated to the
# installed `csb --config C target install <alias> --yes` (root, owner's ssh config), never as the service user.
def test_p11_targets_need_unlocked_daemon_and_run_as_root_cli(tmp_path):
    rig = Rig()
    assert {"daemon", "keys", "hostkeys", "aliases"} <= set(rig.step("targets").needs)
    got: list[list[str]] = []

    def run(argv, stdin=None):
        got.append(argv)
        return 0, "{}", ""
    (tmp_path / "install.json").write_text(json.dumps({"exe": "/opt/csb/bin/csb"}))
    h = SystemSetupHost(tmp_path / "config.toml", probe=object(), daemon=object(), meta=tmp_path / "install.json",  # type: ignore[arg-type]
                        pointer=tmp_path / "ptr", run=lambda a, s=None: (0, "", ""))
    import subprocess
    import types
    orig = subprocess.run
    try:
        subprocess.run = lambda argv, **k: (got.append(argv), types.SimpleNamespace(returncode=0, stdout=b"{}", stderr=b""))[1]  # type: ignore[assignment]
        import asyncio
        asyncio.run(h.install_target("web"))
    finally:
        subprocess.run = orig  # type: ignore[assignment]
    assert got == [["/opt/csb/bin/csb", "--config", str(tmp_path / "config.toml"), "--json", "target", "install", "web", "--yes"]]


async def test_p11_locked_daemon_blocks_targets():
    rig = Rig()
    rig.w.fail["start_unlocked"] = SetupBlockedError("locked", step="daemon", fix_hint="x")
    with pytest.raises(SetupBlockedError):
        await _run(rig)
    assert not rig.w.installed and ("install_target", "web") not in rig.w.calls


# P12 TOTP: enrolled through the daemon (never root CLI); an unconfirmed enrolment keeps the step (and doctor) pending/blocked.
async def test_p12_totp_enrol_via_daemon_and_wrong_code_blocks():
    rig = Rig(prompter=FakeSetupPrompter(codes=["000000"] * 3))
    with pytest.raises(SetupBlockedError) as e:
        await _run(rig)
    assert e.value.details["step"] == "totp" and not rig.w.totp and ("enrol_totp",) in rig.w.calls
    assert [k for k, _ in rig.prompter.calls].count("code") == 3
    assert (await rig.step("totp").detect(rig.ctx())).status == "pending"


# P13 consent IP: the prompt names the client IP (Amendment 11c); unknown when absent; default No.
@pytest.mark.parametrize("ip,shown", [("203.0.113.5", "from 203.0.113.5?"), (None, "from unknown IP?")])
async def test_p13_consent_shows_ip(ip, shown):
    pc = PendingConsent("req-1", "Claude Desktop", ip)
    rig = Rig(prompter=FakeSetupPrompter(consent=pc))
    await _run(rig)
    q = [q for k, q in rig.prompter.calls if k == "confirm" and q.startswith("Approve")]
    assert q == [f"Approve Claude Desktop {shown}"] and ("decide_consent", "req-1", False) in rig.w.calls


# Primary-gid + run_as_user: the vault-creating child really drops to the service user (fork+setuid), files are theirs, the error text
# (never the args = passphrase) comes back.
@ROOT_ONLY
def test_run_as_user_real_fork_setuid(tmp_path):
    import tempfile
    d = Path(tempfile.mkdtemp(prefix="csb-rau-"))  # pytest's tmp root is 0700 root: `nobody` could not enter it
    d.chmod(0o777)
    pw = pwd.getpwnam("nobody")
    out = d / "f"

    def child(path: str, secret: str) -> None:
        Path(path).write_text(f"{os.geteuid()}:{os.getegid()}")
        if secret == "boom":
            raise ValueError("bad vault")
    run_as_user("nobody", child, str(out), "ok")
    assert out.read_text() == f"{pw.pw_uid}:{pw.pw_gid}" and out.stat().st_uid == pw.pw_uid
    from csb.errors import CsbError
    with pytest.raises(CsbError) as e:
        run_as_user("nobody", child, str(d / "g"), "boom")
    assert "ValueError: bad vault" in str(e.value) and "boom" not in str(e.value)
    assert os.geteuid() == 0  # the parent keeps its privileges
    import shutil
    shutil.rmtree(d)


async def test_check_mode_mutates_nothing():
    rig = Rig()
    _, ok = await rig.runner.check(rig.ctx(check_only=True))
    assert not ok and mutations(rig.w) == [] and rig.w.config == ConfigState("absent")


# Fresh host: detection runs BEFORE the service user exists; the daemon probe must say "not reachable", not raise (found by the docker e2e).
def test_daemon_probe_without_service_user_is_unreachable(tmp_path):
    from csb.adapters.daemon_control import SocketDaemonControl
    cfg = tmp_path / "config.toml"
    cfg.write_text('[server]\nservice_user = "csb-no-such-user"\n')
    assert SocketDaemonControl(cfg).reachable() is False


# `--yes` on a terminal must still ask the passphrase/TOTP on the tty (docker e2e), while y/n questions follow --yes and default-No stays No.
def test_yes_on_a_tty_asks_secrets_but_not_confirms():
    import io

    from csb.cli import ui
    from csb.cli.setup_prompter import TtyPrompter
    secrets = iter(["pw-1", "pw-1"])
    p = TtyPrompter(ui.make_console(io.StringIO(), width=80), ask=lambda q: pytest.fail(f"asked: {q}"), secret=lambda q: next(secrets),
                    opts=SetupOptions(assume_yes=True))
    assert p.secret_twice("Choose the unlock passphrase", "w") == "pw-1"
    assert p.confirm("Install on web?", "plan", True) is True
    assert p.confirm("Approve X from 203.0.113.5?", "w", False) is False


# Existing install with its own credentials_file: detection honours it (no second plaintext copy).
def test_creds_path_follows_existing_config(tmp_path):
    import types
    cfg = tmp_path / "c.toml"
    cfg.write_text('[tunnel]\ncredentials_file = "/srv/csb/cred.json"\n')
    h = SystemSetupHost(cfg, probe=types.SimpleNamespace(), daemon=types.SimpleNamespace(), meta=tmp_path / "m", pointer=tmp_path / "p")  # type: ignore[arg-type]
    assert h.creds_path("nobody", "t") == Path("/srv/csb/cred.json")
    cfg.write_text("")
    assert h.creds_path("nobody", "t").name == "tunnel-credentials.json"
