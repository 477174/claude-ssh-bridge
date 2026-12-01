from __future__ import annotations

import asyncio
import io
from pathlib import Path
from types import SimpleNamespace

import pytest

from csb.cli import cmd_setup, ui
from csb.cli.setup_prompter import NonInteractivePrompter, TtyPrompter
from csb.cli.ui import render_setup as rs
from csb.errors import ConfigError
from csb.ports import SetupOptions, StepState


def mk(colour: bool):
    buf = io.StringIO()
    return ui.make_console(buf, width=80, force_colour=colour), buf


class Runner:
    def __init__(self, states):
        self.states = states

    async def plan(self, ctx):
        return [(SimpleNamespace(id=i, title=i.title()), s) for i, s in self.states]

    async def run(self, ctx):
        return [SimpleNamespace(step=i, changed=s.status != "done") for i, s in self.states]


def test_build_options_flags():
    o = cmd_setup.build_options(yes=True, check=False, reconfigure=["tunnel"], aliases="a, b", hostname="h", tunnel_name=None,
                                service_user="csb", allow_wsl_automount=False, first_grant_timeout=9, owner="alice", migrate_only=True)
    assert o.aliases == ("a", "b") and o.reconfigure == ("tunnel",) and o.first_grant_timeout_s == 9 and o.owner == "alice" and o.migrate_only
    assert not hasattr(o, "consent_timeout_s") and not hasattr(o, "skip_consent")


def test_non_root_refuses_with_sudo(capsys):
    st = SimpleNamespace(view=lambda err=False: mk(False)[0], config=None)
    u, buf = mk(False)
    st.view = lambda err=False: u
    assert cmd_setup.run_setup(st, SetupOptions(), euid=1000) == 1
    assert "sudo csb setup" in buf.getvalue()


@pytest.mark.parametrize("colour", [False, True])
def test_checklist_and_check_exit(colour):
    u, buf = mk(colour)
    st = SimpleNamespace(view=lambda err=False: u, config=None)
    r = Runner([("a", StepState("done")), ("b", StepState("pending"))])
    assert cmd_setup.run_setup(st, SetupOptions(check_only=True), euid=0, interactive=False, runner=r) == 1
    out = buf.getvalue()
    assert ("\x1b[" in out) == colour and "A: done" in out and "B: pending" in out


def test_summary_lists_next_commands():
    u, buf = mk(False)
    rs.render_summary(u, [("A", True)], "https://h/mcp")
    for c in ("csb on", "csb off", "csb status", "csb panic"):
        assert c in buf.getvalue()


def test_noninteractive_refusals():
    p = NonInteractivePrompter(SetupOptions())
    for f in (lambda: p.code("c", "w"), lambda: p.text("Public hostname", "w", None),
              lambda: p.checklist("q", "w", [("a", "")], []), lambda: p.confirm("Install?", "w", True)):
        with pytest.raises(ConfigError):
            f()
    assert p.confirm("Pin?", "w", False) is False
    assert NonInteractivePrompter(SetupOptions(assume_yes=True)).confirm("Install?", "w", True) is True
    async def now() -> bool:
        return True
    assert asyncio.run(p.wait_first_grant(now, 1)) is True  # reports the current state, never blocks


def test_tty_prompter_defaults_and_why():
    u, buf = mk(False)
    answers = iter(["", "", "2,a", "y"])
    p = TtyPrompter(u, ask=lambda _: next(answers), secret=lambda _: "x")
    assert p.text("Host", "because", "dflt") == "dflt"
    assert p.confirm("Install?", "why", True) is True
    assert p.checklist("q", "w", [("a", ""), ("b", "")], []) == ["b", "a"]
    assert p.confirm("Approve c from 203.0.113.9?", "w", False) is True
    assert "because" in buf.getvalue()


def test_tty_code_rejects_non_digits():
    u, _ = mk(False)
    seq = iter(["abc", "123456"])
    assert TtyPrompter(u, secret=lambda _: next(seq)).code("Code", "w") == "123456"


def test_first_grant_wait_times_out_false_and_returns_true_when_granted():
    u, buf = mk(False)

    async def never():
        return False

    async def yes():
        return True
    assert asyncio.run(TtyPrompter(u, poll_s=0.01).wait_first_grant(never, 0)) is False
    assert asyncio.run(TtyPrompter(u, poll_s=0.01).wait_first_grant(yes, 5)) is True
    assert "Connected" in buf.getvalue()


def test_tty_prompter_has_no_passphrase_or_consent_methods_and_notice_prints():
    u, buf = mk(False)
    p = TtyPrompter(u, secret=lambda _q: "x")
    p.notice("Add the connector", ["URL: https://h/mcp"])
    assert "URL: https://h/mcp" in buf.getvalue()
    for gone in ("secret", "secret_twice", "wait_consent"):
        assert not hasattr(p, gone) and not hasattr(NonInteractivePrompter(SetupOptions()), gone)


def test_default_config_follows_the_pointer_when_its_dir_is_root_owned(tmp_path, monkeypatch):
    cfg = tmp_path / "c.toml"
    cfg.write_text("x = 1\n")
    monkeypatch.delenv("CSB_CONFIG", raising=False)
    monkeypatch.setattr(cmd_setup, "read_config_pointer", lambda: cfg)
    monkeypatch.setattr(cmd_setup, "_root_dir", lambda p: True)
    assert cmd_setup._default_config() == cfg
    monkeypatch.setattr(cmd_setup, "_root_dir", lambda p: False)  # old install under the service user's home: relocated to /etc/csb
    assert cmd_setup._default_config() == Path("/etc/csb/config.toml")
    monkeypatch.setattr(cmd_setup, "read_config_pointer", lambda: None)
    assert cmd_setup._default_config() == Path("/etc/csb/config.toml")
    monkeypatch.setenv("CSB_CONFIG", "/x/y.toml")
    assert cmd_setup._default_config() == Path("/x/y.toml")


def test_migrate_command_is_dry_run_capable_and_passes_the_flag(monkeypatch):
    import typer
    from typer.testing import CliRunner
    seen = {}
    monkeypatch.setattr(cmd_setup, "run_setup", lambda st, opts, **kw: seen.update(opts=opts, kw=kw) or 0)
    monkeypatch.setattr(cmd_setup, "S", lambda ctx: SimpleNamespace(yes=False))
    app = typer.Typer()
    cmd_setup.register(app)
    r = CliRunner().invoke(app, ["migrate", "--dry-run", "--owner", "alice"])
    assert r.exit_code == 0 and seen["opts"].migrate_only and seen["opts"].owner == "alice" and seen["kw"] == {"dry_run": True}
    r = CliRunner().invoke(app, ["setup", "--check", "--first-grant-timeout", "0"])
    assert r.exit_code == 0 and seen["opts"].check_only and seen["opts"].first_grant_timeout_s == 0 and not seen["opts"].migrate_only


async def test_drive_passes_dry_run_answer_to_the_context():
    u, _ = mk(False)
    got = {}

    class R(Runner):
        async def plan(self, ctx):
            got["answers"] = dict(ctx.answers)
            return await super().plan(ctx)
    st = SimpleNamespace(view=lambda err=False: u, config=None)
    await cmd_setup._drive(st, SetupOptions(check_only=True), None, Path("/x"), u, R([("a", StepState("done"))]), {"dry_run": True})
    assert got["answers"] == {"dry_run": True}


def test_root_dir_walks_the_whole_chain(tmp_path):
    import os

    from csb.cli.cmd_setup import _root_dir
    d = tmp_path / "a" / "b"
    d.mkdir(parents=True)
    f = d / "config.toml"
    f.write_text("x")
    if os.geteuid() == 0:
        assert _root_dir(f)
        (tmp_path / "a").chmod(0o777)  # a grandparent the service user could write
    assert not _root_dir(f)
