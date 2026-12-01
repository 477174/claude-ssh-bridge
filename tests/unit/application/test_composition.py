import os
import stat

import pytest
import tomli_w

from csb import composition as c
from csb.adapters.clock import SystemClock
from csb.adapters.egress_ip import EGRESS_CACHE_S
from csb.adapters.event_bus import InProcessEventBus
from csb.config.schema import ApprovalCfg, AuditCfg, SshCfg
from csb.errors import (
    BridgeDisabledError,
    BridgeLockedError,
    ConfigError,
    CsbError,
    PanicLockedError,
)
from csb.events import BridgeEnabled, CommandStarted
from tests.fakes.samples import T0, sample_config

PW = "correct horse battery 42!"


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
    assert set(c.AUTH_PROVIDERS) == {"cloudflare_access", "oidc_jwt", "builtin"}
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
    with pytest.raises(BridgeLockedError):  # D1: no vault -> never enabled
        await c.run_op(app, "on")
    assert app.state.view().enabled is False
    app.vault.init(PW)  # type: ignore[union-attr]
    app.vault.lock("cli")  # type: ignore[union-attr]
    with pytest.raises(BridgeLockedError):  # vault locked -> never enabled
        await c.run_op(app, "on")
    app.vault.unlock(PW)  # type: ignore[union-attr]
    assert (await c.run_op(app, "on"))["enabled"] is True
    assert (await c.run_op(app, "status"))["enabled"] is True
    assert (await c.run_op(app, "off"))["enabled"] is False
    with pytest.raises(CsbError):
        await c.run_op(app, "pending")
    p = await c.run_op(app, "panic")
    assert p["key_revoked"] is True
    with pytest.raises(PanicLockedError):
        await c.run_op(app, "on")
    app.vault.unlock(PW)  # type: ignore[union-attr]  # panic locked the vault
    assert (await c.run_op(app, "on", {"clear_panic": True}))["panic_locked"] is False


async def test_control_socket_roundtrip(tmp_path, monkeypatch):
    from csb.adapters.control_socket import ControlSocketServer
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path / "run"))
    app = c.build(write_cfg(tmp_path), check_perms=False, state_dir=tmp_path / "state")
    ctl = ControlSocketServer(c.control_socket_path(app.store.state_dir()), c.control_ops(app))
    await ctl.start()
    try:
        with pytest.raises(BridgeLockedError):  # daemon refuses `on` while locked / no vault
            await c.run_op(app, "on")
        app.vault.init(PW)  # type: ignore[union-attr]
        app.vault.lock("cli")  # type: ignore[union-attr]
        app.vault.unlock(PW)  # type: ignore[union-attr]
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


async def test_egress_resolver_url_cache_and_fail_closed(monkeypatch):
    from tests.fakes.ports import FakeClock
    from tests.unit.application.world import alias
    calls = []

    async def fake_resolve(url):
        calls.append(url)
        return "198.51.100.7", None

    monkeypatch.setattr(c.EgressIp, "_probe", staticmethod(fake_resolve))
    clk = FakeClock()
    r = c.EgressIp(clk, "https://echo.example.com/")
    assert await r("web-1", alias()) == "198.51.100.7" and await r("web-2", alias()) == "198.51.100.7"
    assert calls == ["https://echo.example.com/"]
    clk.advance(EGRESS_CACHE_S + 1)
    await r("web-1", alias())
    assert len(calls) == 2


async def test_egress_resolve_unknown_on_empty_url_bad_body_and_error():
    import httpx
    assert (await c.EgressIp._probe(""))[0] is None
    for handler in (lambda req: httpx.Response(200, text="<html>nope</html>"), lambda req: httpx.Response(500, text="198.51.100.4"),
                    lambda req: (_ for _ in ()).throw(httpx.ConnectError("x"))):
        real = httpx.AsyncClient
        monkey = lambda *a, _h=handler, _real=real, **k: _real(*a, transport=httpx.MockTransport(_h), **k)
        orig = c.httpx.AsyncClient
        c.httpx.AsyncClient = monkey
        try:
            assert (await c.EgressIp._probe("https://echo.example.com/"))[0] is None
        finally:
            c.httpx.AsyncClient = orig


def test_no_env_or_local_address_fallback():
    assert not hasattr(c, "ENV_EGRESS_ECHO_URL") and not hasattr(c, "_local_route_address")


def test_validate_providers_calls_auth_hook(monkeypatch):
    from tests.fakes.samples import sample_config
    seen = []
    monkeypatch.setitem(c.AUTH_VALIDATORS, "oidc_jwt", lambda cfg: seen.append(cfg.auth.provider))
    cfg = sample_config()
    c.validate_providers(cfg)
    assert seen == [cfg.auth.provider]


def test_validate_providers_rejects_http_jwks():
    import pytest

    from csb.config.schema import AuthCfg
    from tests.fakes.samples import sample_config
    cfg = sample_config()
    bad = cfg.model_copy(update={"auth": AuthCfg(**{**cfg.auth.model_dump(), "provider": "oidc_jwt", "issuer": "https://i.example.com/",
                                                     "jwks_url": "http://fake-access:8080/jwks.json"})})
    with pytest.raises(ConfigError):
        c.validate_providers(bad)


def test_build_helpers_return_adapters():
    assert c.build_cf_api("t", None, dry_run=True).dry_run is True
    assert hasattr(c.build_ssh_resolver(), "resolve") and hasattr(c.build_service_user_manager(lambda p: None), "create")


def test_target_payload_gate_conf_is_enforce_with_deny(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path / "run"))
    c.FileKeyStore(tmp_path / "ssh" / "id_ed25519").generate(force=False)
    app = c.build(write_cfg(tmp_path), check_perms=False, state_dir=tmp_path / "state")
    conf = app.targets._payload("web-1").gate_conf
    assert "mode=enforce\n" in conf and "deny=rm -rf /*" in conf and "mode=open" not in conf
