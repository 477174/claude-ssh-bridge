"""TargetInstaller adapter: confirmation, from= enforcement, idempotent script shape (fake ssh captures stdin)."""
from __future__ import annotations

import pytest

from csb.adapters.target_installer import OpenSshTargetInstaller
from csb.config.schema import GATE_NONCE_DIR, GATE_PATH, GATE_TICKET_KEY_PATH, AliasCfg
from csb.errors import AliasNotAllowedError, TargetInstallError, UserAbortError
from csb.ports import TargetInstaller
from tests.contract._fake_ssh import calls, make_fake_ssh
from tests.fakes.samples import HOST_FP, HOST_KEY

A = AliasCfg(host="web.example.com", user="deploy", host_key_fingerprint=HOST_FP, host_key=HOST_KEY)
LINE = f'from="198.51.100.7/32",restrict,command="{GATE_PATH}" ssh-ed25519 AAAAC3 csb-bridge@host'
CONF = "mode=enforce\n"
NOFROM = LINE.replace('from="198.51.100.7/32",', "")


def mk(tmp_path, yes=True, **kw):
    seen: list[str] = []

    async def confirm(t):
        seen.append(t)
        return yes

    exe = make_fake_ssh(tmp_path, "stdin")
    return OpenSshTargetInstaller({"web-1": A}, confirm, ssh_bin=str(exe), **kw), seen


def test_port(tmp_path):
    assert isinstance(mk(tmp_path)[0], TargetInstaller)


async def test_install_flow(tmp_path):
    i, seen = mk(tmp_path)
    await i.install("web-1", "#!/bin/sh\necho gate\n", LINE, CONF, via_user_ssh="my-admin")
    assert len(seen) == 1 and "back up" in seen[0]
    c = calls(tmp_path)[0]
    assert c["argv"][-3] == "my-admin" and "BatchMode=yes" in c["argv"]
    assert "sudo -n sh -s -- install web-1 deploy" in c["argv"][-1]
    assert "alias=web-1" in c["stdin"] and "mode=enforce" in c["stdin"] and "/etc/csb/gate.conf" in c["argv"][-1]
    assert LINE in c["stdin"] and "echo gate" in c["stdin"] and "$AK.csb-bak" in c["stdin"]


async def test_declined_does_nothing(tmp_path):
    i, _ = mk(tmp_path, yes=False)
    with pytest.raises(UserAbortError):
        await i.install("web-1", "g", LINE, CONF, via_user_ssh="my-admin")
    assert calls(tmp_path) == []


async def test_from_required_unless_opt_out(tmp_path):
    i, _ = mk(tmp_path)
    with pytest.raises(TargetInstallError):
        await i.install("web-1", "g", NOFROM, CONF, via_user_ssh="my-admin")
    j, _ = mk(tmp_path, allow_any_source={"web-1"})
    await j.install("web-1", "g", NOFROM, CONF, via_user_ssh="my-admin")


@pytest.mark.parametrize("line", [LINE + "\nssh-rsa AAAA evil", "ssh-ed25519 AAAA x", LINE.replace("restrict", "")])
async def test_bad_lines(tmp_path, line):
    i, _ = mk(tmp_path, allow_any_source={"web-1"})
    with pytest.raises(TargetInstallError):
        await i.install("web-1", "g", line, CONF, via_user_ssh="my-admin")


@pytest.mark.parametrize("via", ["-oProxyCommand=id", "a b", ""])
async def test_bad_via(tmp_path, via):
    i, _ = mk(tmp_path)
    with pytest.raises(TargetInstallError):
        await i.status("web-1", via_user_ssh=via)


async def test_unknown_alias(tmp_path):
    i, _ = mk(tmp_path)
    with pytest.raises(AliasNotAllowedError):
        await i.uninstall("x", via_user_ssh="my-admin")


def test_plan_is_side_effect_free(tmp_path):
    i, seen = mk(tmp_path)
    assert "gate.conf" in i.plan("web-1", "g", LINE, CONF, via_user_ssh="my-admin")
    assert calls(tmp_path) == [] and seen == []


KEY = "00112233445566778899aabbccddeeff" * 2


async def test_h1_installer_writes_key_0600(tmp_path):
    i, seen = mk(tmp_path)
    await i.install("web-1", "#!/bin/sh\n", LINE, CONF, via_user_ssh="my-admin", ticket_key=KEY)
    c = calls(tmp_path)[0]
    assert KEY in c["stdin"] and KEY not in " ".join(c["argv"])  # key travels on stdin only
    assert KEY not in seen[0] and GATE_TICKET_KEY_PATH in seen[0] and GATE_NONCE_DIR in seen[0]  # plan never shows the key
    assert 'chmod 600 "$tmpk"' in c["stdin"] and 'mv "$tmpk" "$KEYPATH"' in c["stdin"] and "clear_nonces" in c["stdin"]
    assert GATE_TICKET_KEY_PATH in c["argv"][-1] and GATE_NONCE_DIR in c["argv"][-1]


async def test_h1_install_without_key_leaves_existing(tmp_path):
    i, seen = mk(tmp_path)
    await i.install("web-1", "g", LINE, CONF, via_user_ssh="my-admin")
    assert "TKEYFILE=" not in calls(tmp_path)[0]["stdin"] and "untouched" in seen[0]


@pytest.mark.parametrize("bad", ["", "zz" * 32, "AB" * 32, KEY[:-1], KEY + "0"])
async def test_h1_bad_key_refused(tmp_path, bad):
    i, _ = mk(tmp_path)
    with pytest.raises(TargetInstallError):
        await i.install("web-1", "g", LINE, CONF, via_user_ssh="my-admin", ticket_key=bad)
    with pytest.raises(TargetInstallError):
        await i.rotate_ticket_key("web-1", bad, via_user_ssh="my-admin")
    assert calls(tmp_path) == []


async def test_h1_conf_gets_alias_and_refuses_open_or_foreign_alias(tmp_path):
    i, _ = mk(tmp_path)
    for conf in ("mode=open\n", "mode=enforce\nalias=other\n"):
        with pytest.raises(TargetInstallError):
            await i.install("web-1", "g", LINE, conf, via_user_ssh="my-admin")
    await i.install("web-1", "g", LINE, "mode=enforce\nalias=web-1\n", via_user_ssh="my-admin")
    assert calls(tmp_path)[0]["stdin"].count("alias=web-1") == 1


async def test_h1_rotate_ticket_key(tmp_path):
    i, seen = mk(tmp_path)
    await i.rotate_ticket_key("web-1", KEY, via_user_ssh="my-admin")
    c = calls(tmp_path)[0]
    assert "sh -s -- rotate web-1 deploy" in c["argv"][-1] and KEY in c["stdin"] and KEY not in seen[0]
    assert "write_key; clear_nonces" in c["stdin"]
    (tmp_path / "x").mkdir()
    j, _ = mk(tmp_path / "x", yes=False)
    with pytest.raises(UserAbortError):
        await j.rotate_ticket_key("web-1", KEY, via_user_ssh="my-admin")


async def test_h1_status_parses_v2_fields(tmp_path):
    i, _ = mk(tmp_path)
    i._exec = lambda *a, **k: _ret("key_installed=1\nconf_installed=1\nticket_key=1\ngate_version=2\nhostkey_fp=ab\ngate_installed=1\n")  # type: ignore[method-assign]
    st = await i.status("web-1", via_user_ssh="my-admin")
    assert st["installed"] is True and st["ticket_key"] is True and st["gate_version"] == "2" and st["hostkey_fp"] == "ab"


async def _ret(v):
    return v


def _sh_prune(tmp_path, names, keep, dry="0"):
    """Run the real remote script's prune action locally against a fake home (no ssh)."""
    import subprocess

    from csb.adapters.target_installer import _SCRIPT
    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    etc = tmp_path / "etc"
    etc.mkdir()
    for n in names:
        (home / ".ssh" if n.startswith("authorized_keys") else etc).joinpath(n).write_text("x")
    (home / ".ssh" / "authorized_keys").write_text("live")
    (etc / "gate.conf").write_text("live")
    (etc / "csb-gate").write_text("live")
    script = _SCRIPT.replace('HOME_DIR=$(getent passwd "$TUSER" 2>/dev/null | cut -d: -f6 || true)', f'HOME_DIR={home}')
    r = subprocess.run(["sh", "-s", "--", "prune", "web-1", "x", str(etc / "csb-gate"), str(etc / "gate.conf"), "/nonexistent/k", "/nonexistent/n", str(keep), dry],
                       input=script, capture_output=True, text=True, check=False)
    assert r.returncode == 0, r.stderr
    return home, etc, r.stdout


def test_h12_prune_only_csb_backups(tmp_path):
    names = ["authorized_keys.csb-bak.20260101000000", "authorized_keys.csb-bak.20260102000000", "authorized_keys.csb-bak.20260103000000",
             "authorized_keys.bak", "authorized_keys.bak.20260101", "authorized_keys.csb-bak.notadate", "authorized_keys.csb-bak.2026",
             "gate.conf.csb-bak.20260101000000", "gate.conf.csb-bak.20260102000000", "csb-gate.csb-bak.20260101000000"]
    home, etc, out = _sh_prune(tmp_path, names, 1)
    left = sorted(p.name for p in (*(home / ".ssh").iterdir(), *etc.iterdir()))
    assert "authorized_keys.csb-bak.20260103000000" in left and "authorized_keys.csb-bak.20260101000000" not in left
    assert "authorized_keys.csb-bak.20260102000000" not in left and "gate.conf.csb-bak.20260102000000" in left
    assert "gate.conf.csb-bak.20260101000000" not in left and "csb-gate.csb-bak.20260101000000" in left
    for keep in ("authorized_keys.bak", "authorized_keys.bak.20260101", "authorized_keys.csb-bak.notadate", "authorized_keys.csb-bak.2026"):
        assert keep in left  # legacy / non-matching names never touched
    assert {"authorized_keys", "gate.conf", "csb-gate"} <= set(left)
    assert out.count("removed ") == 3


def test_h12_prune_dry_run_removes_nothing(tmp_path):
    names = ["authorized_keys.csb-bak.20260101000000", "authorized_keys.csb-bak.20260102000000"]
    home, _, out = _sh_prune(tmp_path, names, 1, dry="1")
    assert out.strip().startswith("would-remove ") and len(list((home / ".ssh").glob("authorized_keys.csb-bak.*"))) == 2


async def test_h12_prune_confirm_and_path_filter(tmp_path):
    i, _seen = mk(tmp_path, yes=False)
    outs = ["would-remove /root/.ssh/authorized_keys.csb-bak.20260101000000\nwould-remove /etc/passwd\nremoved /x/authorized_keys.bak\n"]
    i._exec = lambda *a, **k: _ret(outs[0])  # type: ignore[method-assign]
    assert await i.prune_backups("web-1", 1, via_user_ssh="my-admin", dry_run=True) == ["/root/.ssh/authorized_keys.csb-bak.20260101000000"]
    with pytest.raises(UserAbortError):
        await i.prune_backups("web-1", 1, via_user_ssh="my-admin")
    with pytest.raises(TargetInstallError):
        await i.prune_backups("web-1", -1, via_user_ssh="my-admin")


async def test_h12_install_names_backups_csb_bak(tmp_path):
    i, _ = mk(tmp_path)
    await i.install("web-1", "g", LINE, CONF, via_user_ssh="my-admin")
    s = calls(tmp_path)[0]["stdin"]
    assert '"$AK.csb-bak.$TS"' in s and 'bak "$GATE"; bak "$CONF"' in s and ".bak." not in s.replace(".csb-bak.", "")
