"""e2e scenarios (docker compose, one stack run per profile). Scenario lists are read from docker/mcp-sim/sim.py."""
import ast

import pytest

from tests.conftest import ROOT
from tests.e2e.conftest import PROFILES, scenario_results

pytestmark = pytest.mark.e2e

OIDC_ONLY = {"forged_or_expired_jwt", "idle_auto_off", "panic"}  # mirrors sim.OIDC_ONLY (guarded below)


def _literal(name: str) -> list[str]:
    for n in ast.parse((ROOT / "docker/mcp-sim/sim.py").read_text()).body:
        if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == name:
            return list(ast.literal_eval(n.value))
    raise AssertionError(f"{name} missing")


def names() -> list[str]:
    return _literal("SCENARIO_NAMES")


def profile_names(profile: str) -> list[str]:
    return [n for n in names() if (not n.startswith("builtin_") if profile == "oidc" else n not in OIDC_ONLY)]


REQUIRED = {"read_allowed", "exec_approved_via_elicitation", "exec_denied", "approval_timeout",
            "replayed_approval_rejected", "alias_outside_allowlist", "forged_or_expired_jwt", "kill_switch_off",
            "panic", "idle_auto_off", "egress_mismatch_refused",
            "h1_valid_ticket_runs", "h1_replay_refused", "h1_expired_refused", "h1_forged_refused", "h1_tampered_argv",
            "h1_key_only_attack_refused", "h1_v1_refused", "h2_inline_approval_not_granting", "h2_inline_deny_works",
            "h2_cli_approve_runs", "h2_inline_both_flags_grants", "h14_off_kills_agent", "h14_wrong_passphrase_lockout",
            "h14_reboot_locked_until_on"}
REQUIRED_BUILTIN = {"builtin_oauth_dance", "builtin_refresh_reuse", "builtin_lockout", "builtin_revoke",
                    "builtin_panic_revokes", "builtin_dcr_open_redirect", "builtin_pkce_plain_rejected",
                    "builtin_code_reuse", "builtin_totp_replay", "builtin_h9_pending_cap_429",
                    "builtin_h8_login_refused_unconfirmed"}


def test_scenario_list_covers_required():
    assert REQUIRED | REQUIRED_BUILTIN <= set(names())
    assert OIDC_ONLY == set(_literal("OIDC_ONLY"))


@pytest.mark.parametrize("profile,name", [(p, n) for p in PROFILES for n in profile_names(p)])
def test_scenario(profile, name, request):
    res = scenario_results(request.getfixturevalue(f"e2e_log_{profile}"))
    assert name in res, f"scenario {name} did not report"
    status, detail = res[name]
    assert status == "PASS", detail
