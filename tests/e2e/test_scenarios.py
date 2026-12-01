"""e2e scenarios of the simple model (docker compose; pristine sshd target, real wizard/executor/daemon). One stack run per compose file."""
import re

import pytest

from tests.conftest import ROOT
from tests.e2e.conftest import scenario_results

pytestmark = pytest.mark.e2e

RUNTIME = ["wizard_done", "unauthenticated_401", "executor_refuses_when_off", "on_and_oauth_totp_dance_no_consent",
           "setup_check_green_once_a_client_is_authorized", "read_and_exec_run_without_approval_in_mode_none",
           "alias_outside_allowlist_refused", "approval_mode_writes_needs_cli_approve", "approval_mode_all_gates_reads_too",
           "approval_deny_runs_nothing", "off_revokes_grants_and_takes_the_tunnel_down", "idle_auto_off_revokes",
           "daemon_user_cannot_read_the_owner_key_or_switch_the_executor_on", "panic_revokes_stops_executor_and_locks",
           "target_untouched_by_everything"]
MIGRATE = ["dry_run_changes_nothing", "migrate_cleans_everything", "target_non_csb_lines_identical", "local_artefacts_gone",
           "config_is_v2_and_valid", "second_run_is_a_noop"]


def test_scenario_lists_match_the_sims():
    rt = (ROOT / "docker/host/e2e.py").read_text()
    assert set(re.findall(r"^async def s_(\w+)\(", rt, re.MULTILINE)) | {"wizard_done"} == set(RUNTIME)
    mg = (ROOT / "docker/host/migrate.py").read_text()
    assert set(re.findall(r'run\("(\w+)"', mg)) == set(MIGRATE)


@pytest.mark.parametrize("name", RUNTIME)
def test_runtime(name, e2e_log_runtime):
    res = scenario_results(e2e_log_runtime)
    assert name in res, f"scenario {name} did not report"
    assert res[name][0] == "PASS", res[name][1]


@pytest.mark.parametrize("name", MIGRATE)
def test_migrate(name, e2e_log_migrate):
    res = scenario_results(e2e_log_migrate)
    assert name in res, f"scenario {name} did not report"
    assert res[name][0] == "PASS", res[name][1]
