import os

import pytest
import tomli_w

from csb import composition as c
from csb.adapters.clock import SystemClock
from csb.adapters.event_bus import InProcessEventBus
from csb.adapters.executor_client import ExecutorClient
from csb.config.schema import ApprovalCfg, AuditCfg, ExecutorCfg
from csb.errors import (
    BridgeDisabledError,
    ConfigError,
    CsbError,
    ExecutorUnavailableError,
    PanicLockedError,
)
from csb.events import BridgeEnabled, CommandStarted
from tests.fakes.executor import FakeExecutorServer
from tests.fakes.samples import T0, sample_config


def write_cfg(tmp_path, **over):
    over.setdefault("executor", ExecutorCfg(owner="alice", socket_path=str(tmp_path / "ex.sock")))
    cfg = sample_config(audit=AuditCfg(path=str(tmp_path / "audit.jsonl")), **over)
    p = tmp_path / "config.toml"
    p.write_text(tomli_w.dumps(cfg.model_dump(mode="json", exclude_none=True)))
    os.chmod(p, 0o600)
    return p


def test_registries_use_documented_keys():
    assert set(c.TUNNEL_PROVIDERS) == {"cloudflare", "none"}
    assert set(c.AUTH_PROVIDERS) == {"cloudflare_access", "oidc_jwt", "builtin"}
    assert set(c.APPROVAL_CHANNELS) == {"cli"}
    assert set(c.SUPERVISORS) == {"systemd_user", "launchd", "foreground"}
    assert not hasattr(c, "NOTIFIERS") and not hasattr(c, "FileKeyStore") and not hasattr(c, "unlock_cli")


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


def test_build_executor_is_the_unix_socket_client(tmp_path):
    cfg = sample_config(executor=ExecutorCfg(owner="alice", socket_path=str(tmp_path / "x.sock")))
    ex = c.build_executor(cfg)
    assert isinstance(ex, ExecutorClient) and ex._path == str(tmp_path / "x.sock")


def test_no_approval_code_path_when_mode_none(tmp_path):
    app = c.build(write_cfg(tmp_path), check_perms=False, state_dir=tmp_path / "state")
    assert app.cli_channel is None and app.channels == [] and app.facade._exec._mode == "none"
    assert app.panic._executor is app.executor and app.bridge._executor is app.executor and app.ssh is app.executor
    assert app.bridge._revoke_on_off is True


def test_cli_channel_only_when_mode_not_none(tmp_path):
    app = c.build(write_cfg(tmp_path, approval=ApprovalCfg(mode="writes")), check_perms=False, state_dir=tmp_path / "state")
    assert app.cli_channel is not None and app.facade._exec._mode == "writes"


def test_validate_providers_rejects_unknown_channel_and_calls_auth_hook(monkeypatch):
    seen = []
    monkeypatch.setitem(c.AUTH_VALIDATORS, "oidc_jwt", lambda cfg: seen.append(cfg.auth.provider))
    c.validate_providers(sample_config())
    assert seen == ["oidc_jwt"]
    with pytest.raises(ConfigError):
        c.validate_providers(sample_config(approval=ApprovalCfg.model_construct(channels=("ntfy",))))


def test_service_state_dir_of_daemon_when_caller_is_not_the_service_user(tmp_path, monkeypatch):
    import pwd
    cfg = sample_config()
    store = type("S", (), {"state_dir": lambda self: tmp_path / "mine"})()
    me = pwd.getpwuid(os.geteuid())
    def _missing(n):
        raise KeyError(n)
    monkeypatch.setattr(c.pwd, "getpwnam", _missing)
    assert c.service_state_dir(cfg, store) == tmp_path / "mine"  # service user does not exist => caller's own
    monkeypatch.setattr(c.pwd, "getpwnam", lambda n: type("P", (), {"pw_uid": os.geteuid() + 1, "pw_dir": "/home/csb"})())
    assert str(c.service_state_dir(cfg, store)) == "/home/csb/.local/state/csb"
    monkeypatch.setattr(c.pwd, "getpwnam", lambda n: me)
    assert c.service_state_dir(cfg, store) == tmp_path / "mine"


async def test_daemon_ops_against_the_executor_socket(short_tmp, monkeypatch):
    """Real composition + control ops + ExecutorClient over a unix socket: `on` refuses while the executor is OFF; off turns it off."""
    from csb.adapters.control_socket import ControlSocketServer
    st = {"on": False}
    calls, stops = [], []

    async def fake_stop():
        stops.append(1)
    monkeypatch.setattr(c, "stop_executor_units", fake_stop)  # never run the real systemctl

    def handler(req):
        calls.append(req)
        if req["op"] == "status":
            return {"ok": True, "on": st["on"], "since": None, "aliases": ["web-1", "prod-db"], "inflight": 0}
        if req["op"] == "set_on":
            st["on"] = req["on"]
        return {"ok": True}
    app = c.build(write_cfg(short_tmp), check_perms=False, state_dir=short_tmp / "state")
    sock = c.control_socket_path(app.cfg)
    async with FakeExecutorServer(short_tmp / "ex.sock", handler):
        ctl = ControlSocketServer(sock, c.control_ops(app))
        await ctl.start()
        try:
            with pytest.raises(BridgeDisabledError):  # the daemon cannot turn the executor ON
                await c.run_op(app, "on")
            st["on"] = True  # what the owner/root CLI does first
            assert (await c.run_op(app, "on"))["enabled"] is True
            assert (await c.run_op(app, "status"))["server"] == "running" and (await c.run_op(app, "status"))["executor"]["on"] is True
            assert await c.run_op(app, "pending") == []
            with pytest.raises(CsbError) as e:
                await c.run_op(app, "approve", {"id": "abc"})
            assert e.value.code == "approval_not_found"
            assert (await c.run_op(app, "off"))["enabled"] is False and st["on"] is False
            assert any(r["op"] == "set_on" and r["on"] is False and r["reason"] == "off" for r in calls)
            st["on"] = True
            assert (await c.run_op(app, "panic"))["executor_off"] is True and st["on"] is False and stops == [1]
            with pytest.raises(PanicLockedError):
                await c.run_op(app, "on")
        finally:
            await ctl.stop()


async def test_daemon_request_hints_when_daemon_is_down(tmp_path, monkeypatch):
    def _missing(n):  # never reach a real daemon of a service user that exists on the dev host
        raise KeyError(n)
    monkeypatch.setattr(c.pwd, "getpwnam", _missing)
    app = c.build(write_cfg(tmp_path), check_perms=False, state_dir=tmp_path / "state")
    with pytest.raises(CsbError, match="daemon not reachable"):
        await c.daemon_request(app.cfg, app.store, "status")


async def test_executor_down_fails_closed_on_enable(tmp_path):
    app = c.build(write_cfg(tmp_path), check_perms=False, state_dir=tmp_path / "state")
    with pytest.raises(ExecutorUnavailableError):
        await app.bridge.enable()
    assert app.state.view().enabled is False


def test_cloudflared_ingress_written_by_the_controller_matches_drift_detection(tmp_path):
    """The daemon rewrites cloudflared.yml on on/off: it must use the state-relative credential path like `config apply` (else config_drift at restart)."""
    from csb.config import drift
    from csb.config.loader import config_hash
    cfg = sample_config()
    cfg = cfg.model_copy(update={"tunnel": cfg.tunnel.model_copy(update={"provider": "cloudflare", "name": "t", "credentials_file": "tunnel-credentials.json"})})
    ctl = c._tunnel_cloudflare(cfg, tmp_path)
    assert ctl._render(False) == drift.expected_artefacts(cfg, tmp_path, ingress_enabled=False)[tmp_path / "cloudflared.yml"]
    assert config_hash(cfg) in ctl._render(True)
