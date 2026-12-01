"""h14_first_on_creates_vault: the first `csb on` on a TTY is the only secrets setup step (more cases: tests/unit/cli/test_on_first_run.py)."""
from __future__ import annotations

from tests.unit.cli.conftest import cli, svc  # noqa: F401
from tests.unit.cli.test_on_first_run import (
    test_first_on_creates_vault_unlocks_with_same_passphrase as _t,
)
from tests.unit.cli.test_on_first_run import wired  # noqa: F401


def test_h14_first_on_creates_vault(cli, svc, wired):  # noqa: F811
    _t(cli, svc, wired)
