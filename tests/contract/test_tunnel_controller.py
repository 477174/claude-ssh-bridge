"""TunnelController contract, run against cloudflared (fake script) and none (local listener)."""
from __future__ import annotations

import asyncio
import stat
import sys
from pathlib import Path

import pytest

from csb.adapters.cloudflared import CloudflaredController
from csb.adapters.tunnel_none import NoneTunnelController
from csb.errors import TunnelError
from csb.ports import TunnelController

HOST = "csb.example.com"
FAKE = """#!{py}
import sys, time
a = sys.argv[1:]
if a == ["--version"]:
    print("cloudflared version 2024.6.1 (built test)")
elif "run" in a:
    print("Registered tunnel connection", flush=True)
    time.sleep(600)
elif a[:3] == ["tunnel", "route", "dns"]:
    pass
else:
    sys.exit(2)
"""


def _render(enabled: bool) -> str:
    return f"# ingress enabled={enabled}\n"


@pytest.fixture
def cf(tmp_path: Path) -> CloudflaredController:
    script = tmp_path / "fake-cloudflared"
    script.write_text(FAKE.format(py=sys.executable))
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    cred = tmp_path / "cred.json"
    cred.write_text("{}")
    return CloudflaredController(bin=str(script), tunnel_name="my-tunnel", credentials_file=cred,
                                 state_dir=tmp_path / "state", render=_render, stop_grace_s=2)


@pytest.fixture
async def none_ctl():
    server = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    yield NoneTunnelController(port), server
    server.close()
    await server.wait_closed()


def test_conforms(cf: CloudflaredController) -> None:
    assert isinstance(cf, TunnelController)
    assert isinstance(NoneTunnelController(1), TunnelController)


async def test_cloudflared_lifecycle(cf: CloudflaredController) -> None:
    st = await cf.status()
    assert st.cloudflared_version == "2024.6.1" and not st.process_running and not st.ingress_active
    await cf.start()
    try:
        await asyncio.sleep(0.3)
        st = await cf.status()
        assert st.process_running and st.ingress_active and st.connections == 1
        await cf.start()  # idempotent
        await cf.disable_ingress(HOST)
        st = await cf.status()
        assert not st.process_running and not st.ingress_active
        assert "enabled=False" in cf.ingress_path.read_text()
        await cf.enable_ingress(HOST)
        assert (await cf.status()).ingress_active
    finally:
        await cf.stop()
    assert not (await cf.status()).process_running
    await cf.stop()  # idempotent


async def test_cloudflared_start_requires_credentials(cf: CloudflaredController, tmp_path: Path) -> None:
    bad = CloudflaredController(bin=cf._bin, tunnel_name="t", credentials_file=tmp_path / "nope.json",
                                state_dir=tmp_path / "s2", render=_render)
    with pytest.raises(TunnelError):
        await bad.start()


async def test_cloudflared_missing_binary(tmp_path: Path) -> None:
    c = CloudflaredController(bin=str(tmp_path / "absent"), tunnel_name="t", credentials_file=None,
                              state_dir=tmp_path / "s", render=_render)
    assert (await c.status()).cloudflared_version is None
    with pytest.raises(TunnelError):
        await c.start()


async def test_cloudflared_setup_writes_ingress(cf: CloudflaredController) -> None:
    await cf.setup("my-tunnel", HOST, 8765)
    assert cf.ingress_path.read_text() == _render(True)


async def test_none_status_and_noops(none_ctl) -> None:
    ctl, server = none_ctl
    await ctl.start(); await ctl.stop(); await ctl.disable_ingress(HOST); await ctl.enable_ingress(HOST)
    await ctl.setup("x", HOST, 1)
    st = await ctl.status()
    assert st.cloudflared_version is None and st.process_running and st.ingress_active
    server.close()
    await server.wait_closed()
    assert not (await ctl.status()).process_running
