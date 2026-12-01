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
    o = cmd_setup.build_options(yes=True, check=False, reconfigure=["dns"], aliases="a, b", hostname="h", tunnel_name=None,
                                service_user="csb", allow_wsl_automount=False, consent_timeout=9, skip_consent=True)
    assert o.aliases == ("a", "b") and o.reconfigure == ("dns",) and o.skip_consent and o.consent_timeout_s == 9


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
    for c in ("csb on", "csb off", "csb status", "csb pending --watch", "csb approve"):
        assert c in buf.getvalue()


def test_noninteractive_refusals():
    p = NonInteractivePrompter(SetupOptions())
    for f in (lambda: p.secret_twice("p", "w"), lambda: p.code("c", "w"), lambda: p.text("Public hostname", "w", None),
              lambda: p.checklist("q", "w", [("a", "")], []), lambda: p.confirm("Install?", "w", True)):
        with pytest.raises(ConfigError):
            f()
    assert p.confirm("Pin?", "w", False) is False
    assert NonInteractivePrompter(SetupOptions(assume_yes=True)).confirm("Install?", "w", True) is True
    assert asyncio.run(p.wait_consent(None, 1)) is None


def test_tty_prompter_defaults_and_why():
    u, buf = mk(False)
    answers = iter(["", "", "2,a", "y"])
    p = TtyPrompter(u, ask=lambda _: next(answers), secret=lambda _: "x")
    assert p.text("Host", "because", "dflt") == "dflt"
    assert p.confirm("Install?", "why", True) is True
    assert p.checklist("q", "w", [("a", ""), ("b", "")], []) == ["b", "a"]
    assert p.confirm("Approve c from 203.0.113.9?", "w", False) is True
    assert "because" in buf.getvalue()
    assert p.secret_twice("Pass", "w") == "x"


def test_tty_code_rejects_non_digits():
    u, _ = mk(False)
    seq = iter(["abc", "123456"])
    assert TtyPrompter(u, secret=lambda _: next(seq)).code("Code", "w") == "123456"


def test_consent_timeout_returns_none():
    u, _ = mk(False)
    async def poll():
        return None
    assert asyncio.run(TtyPrompter(u, poll_s=0.01).wait_consent(poll, 0)) is None


def test_tty_prompter_secret_once_and_notice():
    u, buf = mk(False)
    p = TtyPrompter(u, secret=lambda _q: "pw")
    assert p.secret("Unlock", "w") == "pw"
    p.notice("Add the connector", ["URL: https://h/mcp"])
    assert "URL: https://h/mcp" in buf.getvalue()
    with pytest.raises(ConfigError):
        NonInteractivePrompter(SetupOptions()).secret("Unlock", "w")


def test_default_config_follows_the_pointer(tmp_path, monkeypatch):
    cfg = tmp_path / "c.toml"
    cfg.write_text("x = 1\n")
    monkeypatch.delenv("CSB_CONFIG", raising=False)
    monkeypatch.setattr(cmd_setup, "read_config_pointer", lambda: cfg)
    assert cmd_setup._default_config() == cfg
    monkeypatch.setattr(cmd_setup, "read_config_pointer", lambda: None)
    assert cmd_setup._default_config() == Path("/etc/csb/config.toml")
    monkeypatch.setenv("CSB_CONFIG", "/x/y.toml")
    assert cmd_setup._default_config() == Path("/x/y.toml")
