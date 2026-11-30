"""TargetInstaller adapter: confirmation, from= enforcement, idempotent script shape (fake ssh captures stdin)."""
from __future__ import annotations

import pytest

from csb.adapters.target_installer import OpenSshTargetInstaller
from csb.config.schema import GATE_PATH, AliasCfg
from csb.errors import AliasNotAllowedError, TargetInstallError, UserAbortError
from csb.ports import TargetInstaller
from tests.contract._fake_ssh import calls, make_fake_ssh
from tests.fakes.samples import HOST_FP, HOST_KEY

A = AliasCfg(host="web.example.com", user="deploy", host_key_fingerprint=HOST_FP, host_key=HOST_KEY)
LINE = f'from="198.51.100.7/32",restrict,command="{GATE_PATH}" ssh-ed25519 AAAAC3 csb-bridge@host'
CONF = "mode=open\n"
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
    assert "mode=open" in c["stdin"] and "/etc/csb/gate.conf" in c["argv"][-1]
    assert LINE in c["stdin"] and "echo gate" in c["stdin"] and "authorized_keys.csb-bak" in c["stdin"]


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
