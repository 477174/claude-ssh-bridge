from __future__ import annotations

import pytest

from csb.cli import cmd_auth
from tests.unit.cli.oauth_fake import SECRET, URI, wire


@pytest.fixture
def oa(svc):
    return wire(svc)


@pytest.fixture
def tty(monkeypatch):
    """Visible /dev/tty code answers, consumed in order (the prompt never reads stdin)."""
    answers: list[str] = []

    def ask(prompt: str) -> str:
        assert "6 digits" in prompt
        return answers.pop(0)
    monkeypatch.setattr(cmd_auth, "tty_line", ask)
    return answers


def test_enroll_shows_once_and_confirms(cli, oa, tty):
    tty.append("123456")
    r = cli("auth", "totp", "enroll")
    assert r.exit_code == 0 and URI in r.stdout and SECRET in r.stdout and oa.confirmed


def test_enroll_wrong_code_exit2(cli, oa, tty):
    tty.extend(["111111", "222222", "333333"])
    r = cli("auth", "totp", "enroll")
    assert r.exit_code == 2 and not oa.confirmed and "code did not match" in r.output


def test_enroll_reprompts_bad_format_and_strips_spaces(cli, oa, tty):
    tty.extend(["12ab", "12 345 6"])  # 1st: bad format -> re-prompt; 2nd: spaces stripped -> "123456"
    r = cli("auth", "totp", "enroll")
    assert r.exit_code == 0 and oa.confirmed and r.output.count("expected exactly 6 digits") == 1 and not tty


def test_enroll_refused_when_confirmed(cli, oa):
    oa.confirmed = True
    assert cli.js("auth", "totp", "enroll")[0] == 2


def test_enroll_json_hides_secret(cli, oa):
    code, out = cli.js("auth", "totp", "enroll", "--code", "123456")
    assert code == 0 and out["data"]["confirmed"] and SECRET not in str(out)
    code, out = cli.js("auth", "totp", "reset", "--yes", "--show-secret")
    assert out["data"]["secret_b32"] == SECRET and out["data"]["reset"]


def test_reset_needs_confirmation(cli, oa, tty):
    r = cli("auth", "totp", "reset", input="n\n")
    assert r.exit_code == 130 and ("enrol", True) not in oa.calls
    tty.append("123456")
    r = cli("auth", "totp", "reset", input="y\n")
    assert r.exit_code == 0 and "revoked" in r.output and ("enrol", True) in oa.calls


def test_show_uri_rules(cli, oa):
    oa.enrolled = True
    assert cli.js("auth", "totp", "show-uri")[0] == 2
    assert cli.js("auth", "totp", "show-uri", "--yes")[0] == 2
    code, out = cli.js("--yes", "auth", "totp", "show-uri", "--show-secret")
    assert code == 0 and out["data"]["secret_b32"] == SECRET
    assert SECRET in cli("auth", "totp", "show-uri", input="y\n").stdout
    assert cli("auth", "totp", "show-uri", input="n\n").exit_code == 130
    oa.confirmed = True
    assert cli("--yes", "auth", "totp", "show-uri").exit_code == 2


def test_unlock(cli, oa):
    assert cli("auth", "unlock").exit_code == 0 and ("unlock",) in oa.calls
