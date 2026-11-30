from __future__ import annotations

import pytest

from tests.unit.cli.oauth_fake import wire


@pytest.fixture
def oa(svc):
    return wire(svc)


def test_sessions_json_no_codes(cli, oa):
    code, out = cli.js("sessions")
    d = out["data"]
    assert code == 0 and d["sessions"][0]["client_name"] == "Claude" and "K7QM" not in str(out)
    assert "Claude" in cli("sessions").stdout


def test_revoke(cli, oa):
    assert cli("revoke", "all", input="n\n").exit_code == 130
    assert cli.js("--yes", "revoke", "all")[1]["data"]["revoked"] == 1
    assert cli.js("--yes", "revoke", "grant", "g12345")[0] == 0
    assert cli.js("--yes", "revoke", "client", "nope")[0] == 19
    assert cli.js("--yes", "revoke", "bogus")[0] == 2


@pytest.mark.parametrize("code", ["K7QM-2XPD", "k7qm2xpd", "k7qm-2xpd"])
def test_consent_forms(cli, oa, code):
    assert cli("consent", code).exit_code == 0 and ("consent", code) in oa.calls


def test_consent_unknown_exit18(cli, oa):
    assert cli.js("consent", "ZZZZ-ZZZZ")[0] == 18


def test_consent_list_and_deny(cli, oa):
    assert "K7QM-2XPD" in cli("consent").stdout
    assert "K7QM" not in cli.js("consent")[1].__str__()
    assert "K7QM" in str(cli.js("consent", "--show-code")[1])
    assert cli("consent", "K7QM-2XPD", "--deny").exit_code == 0 and ("deny", "K7QM-2XPD") in oa.calls
