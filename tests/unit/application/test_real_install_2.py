"""fix/real-install-2 regressions (D1..D8)."""
from __future__ import annotations

import asyncio

import pytest

from csb import composition as c
from csb.application.doctor import run_doctor
from csb.cli.cmd_doctor import build_env
from tests.unit.application.test_composition import write_cfg


def test_d5_doctor_runs_vault_probe_and_fails_plaintext(tmp_path):
    key = tmp_path / "ssh" / "id_ed25519"  # the real layout: cfg.ssh.key_path
    key.parent.mkdir(parents=True)
    key.write_text("PLAINTEXT-KEY")
    app = c.build(write_cfg(tmp_path), check_perms=False, state_dir=tmp_path / "state")
    st = type("St", (), {"store": app.store, "rt": type("Rt", (), {
        "jwks_status": lambda s, cfg: None, "jwt_selftest": lambda s, cfg: None, "egress_ip": lambda s, a, n: None,
        "http_status": None, "control_socket_path": lambda s, d: d / "x", "oauth_doctor": lambda s, a: None})()})()
    env = build_env(st, app, False)
    assert env.extra
    checks = {x.name: x for x in asyncio.run(run_doctor(env))}
    assert checks["vault_plaintext_secret"].status == "FAIL"


def _vault(tmp_path, **kw):
    from csb.adapters.secret_vault import FileSecretVault
    from csb.config.schema import VaultCfg
    from tests.fakes.ports import FakeClock
    v = FileSecretVault(VaultCfg(scrypt_log2_n=15), FakeClock(), vault_dir=tmp_path / "vault", **kw)
    v.init("correct horse battery 42!")
    return v


def test_d6_encrypt_discards_plaintext_totp_and_doctor_warns(tmp_path):
    from csb.adapters.vault_probe import build_vault_probe
    totp, key = tmp_path / "totp.secret", tmp_path / "id"
    totp.write_text('{"secret_b32":"AAAA","confirmed":true}')
    key.write_text("K")
    paths = {"totp": str(totp), "ssh_key": str(key)}
    v = _vault(tmp_path, plaintext_paths=paths)
    res = {n: s for n, s, _ in asyncio.run(build_vault_probe(v, 15)())}
    assert res["totp_predates_vault"] == "warn" and res["vault_plaintext_secret"] == "fail"
    assert v.migrate_plaintext(dict(paths), discard=("totp",)) == ["ssh_key"]
    assert not totp.exists() and not key.exists()
    assert v.get("ssh_key") == b"K"
    from csb.errors import CsbError
    with pytest.raises(CsbError):
        v.get("totp")  # never carried into the vault
    assert "totp_predates_vault" not in {n for n, _, _ in asyncio.run(build_vault_probe(v, 15)())}


# ---------------- D1: delegation exec = service-user-runnable csb from install metadata ----------------
import json
import os
import sys
from types import SimpleNamespace

from csb.config import loader
from csb.errors import ConfigError, InsecurePermissionsError

PW = SimpleNamespace(pw_uid=999, pw_gid=989, pw_dir="/home/csb")


def _meta(tmp_path, exe, mode=0o644):
    m = tmp_path / "install.json"
    m.write_text(json.dumps({"exe": str(exe)}))
    m.chmod(mode)
    return m


def _exe(tmp_path):
    e = tmp_path / "csb"
    e.write_text("#!/bin/sh\n")
    e.chmod(0o755)
    return e


def test_d1_read_install_exe(tmp_path):
    e = _exe(tmp_path)
    assert loader.read_install_exe(tmp_path / "none.json") is None
    assert loader.read_install_exe(_meta(tmp_path, e), owner_uid=os.geteuid()) == str(e)
    with pytest.raises(InsecurePermissionsError):
        loader.read_install_exe(_meta(tmp_path, e, 0o666), owner_uid=os.geteuid())
    with pytest.raises(ConfigError):
        loader.read_install_exe(_meta(tmp_path, "relative/csb"), owner_uid=os.geteuid())
    e.chmod(0o777)  # root-controlled code must not be writable by others
    with pytest.raises(ConfigError):
        loader.read_install_exe(_meta(tmp_path, e), owner_uid=os.geteuid())


def test_d1_delegation_uses_install_meta_never_root_interpreter(monkeypatch):
    from csb.cli import runtime
    monkeypatch.setattr(loader, "read_install_exe", lambda *a, **k: "/opt/csb/bin/csb")
    calls, cd = [], []
    runtime.maybe_delegate(["status"], "csb", euid=0, environ={"XDG_CONFIG_HOME": "/root/.config", "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/0/bus"}, which=lambda n: "/x/" + n,
                           lookup=lambda n: PW, execve=lambda f, a, e: calls.append((a, e)), chdir=cd.append)
    argv, env = calls[0]
    assert argv[-2:] == ["/opt/csb/bin/csb", "status"] and sys.executable not in argv and "-m" not in argv
    assert cd == ["/home/csb"] and "XDG_CONFIG_HOME" not in env and "DBUS_SESSION_BUS_ADDRESS" not in env  # root's bus is not csb's and env["HOME"] == "/home/csb"


def test_d1_no_install_meta_is_a_clear_error(monkeypatch):
    from csb.cli import runtime
    monkeypatch.setattr(loader, "read_install_exe", lambda *a, **k: None)
    with pytest.raises(ConfigError, match="csb service install"):
        runtime.maybe_delegate(["status"], "csb", euid=0, environ={}, which=lambda n: "/x/" + n, lookup=lambda n: PW,
                               execve=lambda *a: None, chdir=lambda d: None)


def test_d1_install_tool_and_meta(tmp_path):
    from csb.adapters import root_checks as rc
    ran = []

    async def run(argv):
        ran.append(argv)
        return 0, "", ""
    exe = asyncio.run(rc.install_tool(run, "git+https://x/y@abc", tmp_path / "opt"))
    assert exe == str(tmp_path / "opt/bin/csb")
    assert ran[0][:2] == ["env", f"UV_TOOL_DIR={tmp_path}/opt/tools"] and ran[0][-3:] == ["install", "--force", "git+https://x/y@abc"]
    assert ran[1][:3] == ["chmod", "-R", "a+rX,go-w"]
    with pytest.raises(ConfigError):
        asyncio.run(rc.install_tool(run, None, tmp_path / "empty"))
    m = tmp_path / "etc" / "install.json"
    assert rc.write_install_meta("/opt/csb/bin/csb", m) is True and rc.write_install_meta("/opt/csb/bin/csb", m) is False
    assert json.loads(m.read_text()) == {"exe": "/opt/csb/bin/csb"} and (m.stat().st_mode & 0o777) == 0o644
    assert rc.tool_spec(lambda: json.dumps({"url": "https://g/r", "vcs_info": {"vcs": "git", "commit_id": "c0"}})) == "git+https://g/r@c0"
    assert rc.tool_spec(lambda: json.dumps({"url": "file:///src"})) == "file:///src" and rc.tool_spec(lambda: None) is None


class _Ops:
    def __init__(self):
        self.calls = []

    @staticmethod
    def tool_spec():
        return "SPEC"

    async def install_tool(self, run, spec):
        self.calls.append(("tool", spec))
        return "/opt/csb/bin/csb"

    def write_install_meta(self, exe):
        self.calls.append(("meta", exe))

    def write_pointer(self, p):
        self.calls.append(("pointer",))

    run_argv = None


# ---------------- D2: config root:csb 0640 - root edits (in-process), csb reads ----------------
def test_d2_config_set_edit_stay_in_root_process():
    from csb.cli.runtime import is_root_only
    assert is_root_only(["config", "set", "a", "b"]) and is_root_only(["--config", "x", "config", "edit"])
    assert not is_root_only(["config", "apply"]) and not is_root_only(["config", "show"])


def test_d2_root_group_config_roundtrip(tmp_path):
    """root-owned, group-readable 0640 config: loads for the service user and for root; root's save keeps owner/mode."""
    from csb.config.store import TomlConfigStore
    p = write_cfg(tmp_path)
    p.chmod(0o640)
    st = TomlConfigStore(p, tmp_path / "state")
    cfg = st.load()
    st.save(cfg)
    assert (p.stat().st_mode & 0o777) == 0o640 and p.stat().st_uid == os.geteuid()
    loader.check_config_perms(p, service_uid=os.geteuid() + 1)  # owned by someone else than the service user: fine
    with pytest.raises(InsecurePermissionsError):
        loader.check_config_perms(p, service_uid=os.geteuid())  # service-user-owned config is refused


# ---------------- D3: root never creates csb state under /root; root doctor = delegated + root checks ----------------
@pytest.mark.skipif(os.geteuid() != 0, reason="needs root")
def test_d3_root_cannot_build_or_write_state_under_root_home(tmp_path, monkeypatch):
    import pwd
    home = pwd.getpwuid(0).pw_dir
    with pytest.raises(ConfigError, match="refusing to create csb state"):
        c.build(write_cfg(tmp_path), check_perms=False, state_dir=__import__("pathlib").Path(home) / ".local/state/csb-test-guard")
    assert not os.path.exists(f"{home}/.local/state/csb-test-guard")
    from csb.config.store import forbid_root_state
    forbid_root_state(tmp_path / "s", "csb")  # elsewhere fine
    forbid_root_state(__import__("pathlib").Path(home) / "x", "root")  # degraded root-as-service-user fine


async def _probe():
    return [("mnt_writable", "fail", "writable"), ("unit_exposure", "ok", "1.0")]


# ---------------- D8: one entry point ----------------
def test_d8_no_csbu_entry_point():
    import tomllib
    from pathlib import Path
    scripts = tomllib.loads((Path(__file__).parents[3] / "pyproject.toml").read_text())["project"]["scripts"]
    assert scripts == {"csb": "csb.cli.main:app"}


def test_d7_secrets_encrypt_is_delegated_to_the_service_user():
    from csb.cli.runtime import is_root_only
    assert not is_root_only(["secrets", "encrypt"]) and not is_root_only(["--config", "c", "secrets", "encrypt"])


# ---------------- D4: root CLI pushes with its own ssh; ticket keys via the unlocked daemon ----------------
class KeySource:
    def __init__(self, locked=False):
        self.calls, self.locked = [], locked

    async def new(self, alias):
        if self.locked:
            from csb.errors import BridgeLockedError
            raise BridgeLockedError("bridge is locked: run `csb on` first")
        self.calls.append(("new", alias))
        return "ab" * 32

    async def commit(self, alias):
        self.calls.append(("commit", alias))

    async def abort(self, alias):
        self.calls.append(("abort", alias))


def _admin(installer, ks):
    from csb.application.target_admin import TargetAdmin, TargetPayload
    return TargetAdmin(installer=installer, aliases=lambda: {"web-1"}, payload=lambda a: TargetPayload("G", "L", "C"), key_source=ks)


def test_d4_install_target_first_then_commit():
    from tests.fakes.ports import FakeTargetInstaller
    inst, ks = FakeTargetInstaller(), KeySource()
    asyncio.run(_admin(inst, ks).install("web-1", via="web-1"))
    assert inst.ticket_keys["web-1"] == "ab" * 32 and ks.calls == [("new", "web-1"), ("commit", "web-1")]


def test_d4_failed_push_aborts_and_never_commits():
    from tests.fakes.ports import FakeTargetInstaller

    class Boom(FakeTargetInstaller):
        async def install(self, *a, **k):
            raise RuntimeError("ssh failed")
    ks = KeySource()
    with pytest.raises(RuntimeError):
        asyncio.run(_admin(Boom(), ks).install("web-1", via="web-1"))
    assert ks.calls == [("new", "web-1"), ("abort", "web-1")]


def test_d4_locked_daemon_stops_before_touching_the_target():
    from csb.errors import BridgeLockedError
    from tests.fakes.ports import FakeTargetInstaller
    inst = FakeTargetInstaller()
    with pytest.raises(BridgeLockedError, match="csb on"):
        asyncio.run(_admin(inst, KeySource(locked=True)).rotate_ticket_key("web-1", via="web-1"))
    assert inst.ticket_keys == {} and inst.installed == {}


def test_d4_daemon_ops_root_only_locked_then_commit(tmp_path):
    from csb.errors import BridgeLockedError, TicketError
    app = c.build(write_cfg(tmp_path), check_perms=False, state_dir=tmp_path / "state")
    ops = c.control_ops(app)
    alias = next(iter(app.cfg.aliases))

    async def go():
        with pytest.raises(ConfigError, match="only available to root"):
            await ops["ticket_key_new"]({"alias": alias}, 1000)
        with pytest.raises(BridgeLockedError, match="csb on"):
            await ops["ticket_key_new"]({"alias": alias}, 0)
        app.vault.init("correct horse battery 42!")
        key = (await ops["ticket_key_new"]({"alias": alias}, 0))["key"]
        with pytest.raises(TicketError):
            app.minter.mint(alias, ("ls",), "0" * 64)  # nothing stored before commit
        with pytest.raises(ConfigError):
            await ops["ticket_key_commit"]({"alias": alias}, 1000)
        await ops["ticket_key_commit"]({"alias": alias}, 0)
        assert app.vault.get(f"ticket/{alias}") == key.encode()
        with pytest.raises(TicketError):
            await ops["ticket_key_commit"]({"alias": alias}, 0)  # single use
        await ops["ticket_key_new"]({"alias": alias}, 0)
        await ops["ticket_key_abort"]({"alias": alias}, 0)
        with pytest.raises(TicketError):
            await ops["ticket_key_commit"]({"alias": alias}, 0)
    asyncio.run(go())


def test_d4_daemon_client_over_real_socket_and_not_running(tmp_path):
    from csb.adapters.control_socket import ControlSocketServer
    from csb.errors import BridgeLockedError
    sock = tmp_path / "run" / "c.sock"
    keys = c.DaemonTicketKeys(sock)
    with pytest.raises(BridgeLockedError, match="csb on"):  # daemon not running
        asyncio.run(keys.new("web-1"))

    async def go():
        async def new(a, uid):
            return {"key": "cd" * 32, "uid": uid}

        async def locked(a, uid):
            raise BridgeLockedError("vault locked")
        srv = ControlSocketServer(sock, {"ticket_key_new": new, "ticket_key_commit": locked}, allowed_uids={os.getuid()})
        await srv.start()
        try:
            assert await keys.new("web-1") == "cd" * 32
            with pytest.raises(BridgeLockedError, match="csb on"):
                await keys.commit("web-1")
        finally:
            await srv.stop()
    asyncio.run(go())
