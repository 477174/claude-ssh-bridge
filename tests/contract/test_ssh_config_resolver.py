"""SshConfigResolver contract: fake and real (`ssh -G`, needs the ssh binary)."""
from __future__ import annotations

import pytest

from csb.errors import SshError
from csb.ports import SshConfigResolver
from tests.contract.suites import harness


@pytest.fixture(params=["fake", "real"])
def r(request, tmp_path, monkeypatch):
    return harness.ssh_resolver(request.param, tmp_path, monkeypatch)


def test_conforms(r):
    assert isinstance(r.port, SshConfigResolver)


async def test_resolves_configured_alias(r):
    h = await r.port.resolve(r.alias)
    assert (h.hostname, h.user, h.port, h.proxy_jump) == (r.hostname, r.user, r.port_no, r.proxy)
    assert len(h.identity_files) >= 1 and h.identity_files[0].endswith("k1")


async def test_unknown_alias_echoes_name(r):
    h = await r.port.resolve(r.unknown)
    assert h.hostname == r.unknown and h.port == 22 and h.proxy_jump is None


@pytest.mark.parametrize("bad", ["-oProxyCommand=x", "a b", "", "a;b"])
async def test_option_injection_refused(r, bad):
    with pytest.raises(SshError):
        await r.port.resolve(bad)
