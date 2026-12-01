import pytest

from csb import application as app
from csb import events as ev
from csb.errors import AliasNotAllowedError, ConfigError, SshError
from tests.fakes.ports import FakeProcessSupervisor
from tests.unit.application.world import make_world


def alias_admin(w):
    return app.AliasAdmin(store=w.store, ssh=w.ssh, validate=lambda c: None)


async def test_alias_add_writes_name_only_duplicate_rejected(tmp_path):
    w = make_world(tmp_path)
    adm = alias_admin(w)
    a = adm.add("new-1", ("uptime",))
    assert a.read_patterns == ("uptime",) and "new-1" in w.store.load().aliases
    with pytest.raises(ConfigError):
        adm.add("new-1")


async def test_alias_add_on_readonly_config_says_sudo(tmp_path):
    w = make_world(tmp_path)

    def ro(cfg):
        raise PermissionError("ro")
    w.store.save = ro
    with pytest.raises(ConfigError, match="sudo"):
        alias_admin(w).add("new-1")


async def test_alias_remove_list_test(tmp_path):
    w = make_world(tmp_path)
    adm = alias_admin(w)
    assert [r["alias"] for r in adm.list()] == ["prod-db", "web-1"]
    assert (await adm.test("web-1"))["ok"] is True
    assert "removed web-1" in adm.remove("web-1") and "web-1" not in w.store.load().aliases
    with pytest.raises(AliasNotAllowedError):
        adm.remove("web-1")
    with pytest.raises(AliasNotAllowedError):
        await adm.test("web-1")


async def test_alias_test_reports_executor_errors(tmp_path):
    w = make_world(tmp_path, executor_on=False)
    from csb.errors import BridgeDisabledError
    with pytest.raises(BridgeDisabledError):
        await alias_admin(w).test("web-1")
    w.ssh.on = True

    async def bad(alias):
        raise SshError("denied")
    w.ssh.probe = bad
    with pytest.raises(SshError):
        await alias_admin(w).test("web-1")


async def test_service_install_reloads_before_start_when_supported(tmp_path):
    order = []

    class Sup(FakeProcessSupervisor):
        async def reload(self):
            order.append("reload")

        async def start(self, name):
            order.append("start")

    adm = app.ServiceAdmin(supervisor=Sup(tmp_path), name="csb", unit_text=lambda: "[Unit]\n")
    await adm.install()
    assert order == ["reload", "start"]
    plain = app.ServiceAdmin(supervisor=FakeProcessSupervisor(tmp_path), name="csb", unit_text=lambda: "x")
    await plain.install()
    assert (await plain.status()).running


async def test_tunnel_admin_setup_uses_config(tmp_path):
    w = make_world(tmp_path)
    await app.TunnelAdmin(cfg=w.cfg, tunnel=w.tunnel).setup()
    assert w.tunnel.setups == [("", w.cfg.tunnel.hostname, w.cfg.server.port)]


async def test_check_drift_publishes_and_apply(tmp_path):
    w = make_world(tmp_path)
    d = app.CheckDrift(detect=lambda: ["a", "b"], clock=w.clock, bus=w.bus)
    assert await d.run() == ["a", "b"] and [e.artefact for e in w.events(ev.ConfigDriftDetected)] == ["a", "b"]
    assert app.ConfigApply(apply=lambda dry: ["x"] if dry else []).run(dry_run=True) == ["x"]
