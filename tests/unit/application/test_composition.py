import os
import stat

import pytest
import tomli_w

from csb import composition as c
from csb.adapters.clock import SystemClock
from csb.adapters.event_bus import InProcessEventBus
from csb.config.schema import ApprovalCfg, AuditCfg, SshCfg
from csb.errors import BridgeDisabledError, ConfigError, CsbError, PanicLockedError
from csb.events import BridgeEnabled, CommandStarted
from tests.fakes.samples import T0, sample_config


def write_cfg(tmp_path, **over):
    cfg = sample_config(audit=AuditCfg(path=str(tmp_path / "audit.jsonl")),
                        ssh=SshCfg(key_path=str(tmp_path / "ssh" / "id_ed25519"), known_hosts_path=str(tmp_path / "ssh" / "kh")),
                        approval=ApprovalCfg(channels=("cli",)), **over)
    p = tmp_path / "config.toml"
    p.write_text(tomli_w.dumps(cfg.model_dump(mode="json", exclude_none=True)))
    os.chmod(p, 0o600)
    return p


def test_registries_use_documented_keys():
    assert set(c.TUNNEL_PROVIDERS) == {"cloudflare", "none"}
    assert set(c.AUTH_PROVIDERS) == {"cloudflare_access", "oidc_jwt"}
    assert set(c.APPROVAL_CHANNELS) == {"elicitation", "cli"}
    assert set(c.NOTIFIERS) == {"ntfy", "telegram", "webhook"}
    assert set(c.SUPERVISORS) == {"systemd_user", "launchd", "foreground"}


def test_split_channels_order_and_requirements():
    cfg = sample_config(approval=ApprovalCfg(channels=("elicitation", "cli")))
    assert c.split_channels(cfg) == (["elicitation", "cli"], [])
    with pytest.raises(ConfigError):
        c.split_channels(sample_config(approval=ApprovalCfg(channels=())))


def test_notifier_without_subconfig_is_config_error():
    with pytest.raises(ConfigError):
        c.NOTIFIERS["ntfy"](sample_config(approval=ApprovalCfg(channels=("cli", "ntfy"))))


def test_unknown_supervisor(tmp_path):
    with pytest.raises(ConfigError):
        c.build_supervisor("nope", tmp_path)


async def test_clock_and_bus_adapters():
    clk = SystemClock()
    assert clk.now().tzinfo is not None and clk.monotonic() <= clk.monotonic()
    bus, seen = InProcessEventBus(), []

    async def bad(e):
        raise RuntimeError("x")

    async def good(e):
        seen.append(e)

    bus.subscribe(BridgeEnabled, bad)
    bus.subscribe(BridgeEnabled, good)
    await bus.publish(BridgeEnabled(at=T0))
    await bus.publish(CommandStarted(at=T0, alias="a", argv=("x",)))  # no subscribers: fine
    assert len(seen) == 1


async def test_build_and_run_op_fallback_without_server(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path / "run"))
    app = c.build(write_cfg(tmp_path), check_perms=False, state_dir=tmp_path / "state")
    with pytest.raises(BridgeDisabledError):
        app.state.ensure_serving()
    assert (await c.run_op(app, "on"))["enabled"] is True
    assert (await c.run_op(app, "status"))["enabled"] is True
    assert (await c.run_op(app, "off"))["enabled"] is False
    with pytest.raises(CsbError):
        await c.run_op(app, "pending")
    p = await c.run_op(app, "panic")
    assert p["key_revoked"] is True
    with pytest.raises(PanicLockedError):
        await c.run_op(app, "on")
    assert (await c.run_op(app, "on", {"clear_panic": True}))["panic_locked"] is False


async def test_control_socket_roundtrip(tmp_path, monkeypatch):
    from csb.adapters.control_socket import ControlSocketServer
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path / "run"))
    app = c.build(write_cfg(tmp_path), check_perms=False, state_dir=tmp_path / "state")
    ctl = ControlSocketServer(c.control_socket_path(app.store.state_dir()), c.control_ops(app))
    await ctl.start()
    try:
        assert (await c.run_op(app, "on"))["enabled"] is True
        assert (await c.run_op(app, "status"))["server"] == "running"
        assert await c.run_op(app, "pending") == []
        with pytest.raises(CsbError) as e:
            await c.run_op(app, "approve", {"id": "abc"})
        assert e.value.code == "approval_not_found"
    finally:
        await ctl.stop()


def test_key_store_generate_rotate_revoke(tmp_path):
    ks = c.FileKeyStore(tmp_path / "k" / "id_ed25519")
    assert ks.generate(force=False).startswith("ssh-ed25519 ")
    assert stat.S_IMODE(os.stat(tmp_path / "k" / "id_ed25519").st_mode) == 0o600
    with pytest.raises(ConfigError):
        ks.generate(force=False)
    old = ks.public_key()
    assert ks.rotate_stage() != old
    ks.rotate_commit()
    assert ks.public_key() != old
    ks.revoke()
    assert not (tmp_path / "k" / "id_ed25519").exists() and (tmp_path / "k" / "id_ed25519.revoked").exists()


async def test_egress_resolver_env_echo_and_cache(monkeypatch):
    import httpx
    from tests.fakes.ports import FakeClock
    from tests.unit.application.world import alias
    calls = []

    async def fake_resolve(a):
        calls.append(1)
        return "198.51.100.7"

    monkeypatch.setattr(c.EgressIp, "_resolve", staticmethod(fake_resolve))
    clk = FakeClock()
    r = c.EgressIp(clk)
    assert await r("web-1", alias()) == "198.51.100.7" and await r("web-1", alias()) == "198.51.100.7"
    assert len(calls) == 1
    clk.advance(c.EGRESS_CACHE_S + 1)
    await r("web-1", alias())
    assert len(calls) == 2
