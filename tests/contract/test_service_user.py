"""ServiceUserManager contract: fake and real (real only exercises the paths that need no privileges)."""
from __future__ import annotations

import pytest

from csb.adapters.service_user import create_argv
from csb.errors import CsbError, UserAbortError
from csb.ports import ServiceUserManager
from tests.contract.suites import harness


@pytest.fixture(params=["fake", "real"])
def kind(request):
    return request.param


def test_conforms_and_plan(kind):
    u = harness.service_user(kind, True)
    assert isinstance(u.port, ServiceUserManager) and not u.port.exists(u.name) and u.name in u.port.plan_create(u.name)


async def test_declined_creates_nothing(kind):
    u = harness.service_user(kind, False)
    with pytest.raises(UserAbortError):
        await u.port.create(u.name)
    assert len(u.seen) == 1 and not u.port.exists(u.name)


async def test_confirmed_create_fake_only(kind):
    u = harness.service_user(kind, True)
    if not u.can_create:
        pytest.skip("N/A: creating a real OS user needs privileges")
    await u.port.create(u.name)
    assert u.port.exists(u.name)


def test_argv_shapes():
    assert create_argv("csb", "linux-x", uid=1000) == ["sudo", "-n", "useradd", "--system", "--create-home", "--shell", "/usr/sbin/nologin", "csb"]
    assert create_argv("csb", "darwin", uid=1000)[:4] == ["sudo", "-n", "sysadminctl", "-addUser"]
    for bad in ("Bad Name", "-x", "a;b", ""):
        with pytest.raises(CsbError):
            create_argv(bad, "linux")
    with pytest.raises(CsbError):
        create_argv("csb", "win32")
