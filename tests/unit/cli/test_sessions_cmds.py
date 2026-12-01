from __future__ import annotations

import pytest

from tests.unit.cli.oauth_fake import wire


@pytest.fixture
def oa(svc):
    return wire(svc)


def test_sessions_json_no_codes(cli, oa):
    code, out = cli.js("sessions")
    d = out["data"]
    assert code == 0 and d["sessions"][0]["client_name"] == "Claude" and "pending_consents" not in d
    assert "Claude" in cli("sessions").stdout


def test_revoke(cli, oa):
    assert cli("revoke", "all", input="n\n").exit_code == 130
    assert cli.js("--yes", "revoke", "all")[1]["data"]["revoked"] == 1
    assert cli.js("--yes", "revoke", "grant", "g12345")[0] == 0
    assert cli.js("--yes", "revoke", "client", "nope")[0] == 19
    assert cli.js("--yes", "revoke", "bogus")[0] == 2


def test_consent_command_removed(cli, oa):
    assert cli("consent", "K7QM-2XPD").exit_code == 2  # TOTP alone authorizes; no per-grant CLI consent
