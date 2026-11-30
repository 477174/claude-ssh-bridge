"""e2e scenarios (docker compose). Scenario list is read from docker/mcp-sim/sim.py (single declaration)."""
import ast

import pytest

from tests.conftest import ROOT
from tests.e2e.conftest import scenario_results

pytestmark = pytest.mark.e2e


def names() -> list[str]:
    for n in ast.parse((ROOT / "docker/mcp-sim/sim.py").read_text()).body:
        if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == "SCENARIO_NAMES":
            return list(ast.literal_eval(n.value))
    raise AssertionError("SCENARIO_NAMES missing")


REQUIRED = {"read_allowed", "exec_approved_via_elicitation", "exec_denied", "approval_timeout",
            "replayed_approval_rejected", "alias_outside_allowlist", "forged_or_expired_jwt", "kill_switch_off",
            "panic", "idle_auto_off", "egress_mismatch_refused"}


def test_scenario_list_covers_required():
    assert REQUIRED <= set(names())


@pytest.mark.parametrize("name", names())
def test_scenario(name, e2e_log):
    res = scenario_results(e2e_log)
    assert name in res, f"scenario {name} did not report"
    status, detail = res[name]
    assert status == "PASS", detail
