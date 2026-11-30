import pytest

from csb import application as app
from csb import events as ev
from csb.config.schema import AliasCfg
from csb.errors import AliasNotAllowedError, ConfigError, UserAbortError
from tests.fakes.ports import FakeProcessSupervisor, FakeTargetInstaller
from tests.fakes.samples import HOST_FP, HOST_KEY
from tests.unit.application.world import make_world

DRAFT = AliasCfg(host="new.example.com", user="deploy", host_key_fingerprint="", host_key="", egress_cidrs=("198.51.100.7/32",))


def alias_admin(w, applied):
    async def scan(name, draft):
        return (f"new.example.com {HOST_KEY}", HOST_FP)

    return app.AliasAdmin(store=w.store, scan=scan, ssh=w.ssh, validate=lambda c: None,
                          apply=lambda c: applied.append(sorted(c.aliases)) or [])


async def test_alias_add_confirmed_pins_both_fields(tmp_path):
    w, applied = make_world(tmp_path), []
    seen = []

    async def yes(a, fp):
        seen.append((a, fp))
        return True

    pinned = await alias_admin(w, applied).add("new-1", DRAFT, confirm=yes)
    assert seen == [("new-1", HOST_FP)] and pinned.host_key == HOST_KEY and pinned.host_key_fingerprint == HOST_FP
    assert "new-1" in w.store.load().aliases and applied and "new-1" in applied[-1]


async def test_alias_add_declined_or_duplicate(tmp_path):
    w, applied = make_world(tmp_path), []

    async def no(a, fp):
        return False

    with pytest.raises(UserAbortError):
        await alias_admin(w, applied).add("new-1", DRAFT, confirm=no)
    assert "new-1" not in w.store.load().aliases and not applied
    with pytest.raises(ConfigError):
        await alias_admin(w, applied).add("web-1", DRAFT, confirm=no)


async def test_alias_add_with_expected_fingerprint_skips_prompt(tmp_path):
    w = make_world(tmp_path)

    async def never(a, fp):
        raise AssertionError("must not prompt")

    await alias_admin(w, []).add("new-1", DRAFT, confirm=never, expected_fingerprint=HOST_FP)


async def test_alias_remove_list_test(tmp_path):
    w, applied = make_world(tmp_path), []
    adm = alias_admin(w, applied)
    assert {a["alias"] for a in adm.list()} == {"web-1", "open-1", "bad-egress"}
    assert "csb target uninstall web-1" in adm.remove("web-1")
    assert "web-1" not in w.store.load().aliases
    with pytest.raises(AliasNotAllowedError):
        adm.remove("web-1")
    assert (await adm.test("open-1"))["ok"] is True
    with pytest.raises(AliasNotAllowedError):
        await adm.test("web-1")


async def test_target_admin_plan_dry_run_and_install(tmp_path):
    w = make_world(tmp_path)
    inst = FakeTargetInstaller()
    t = app.TargetAdmin(installer=inst, aliases=lambda: set(w.cfg.aliases),
                        payload=lambda a: app.TargetPayload("#gate", "line", "mode=enforce\n"))
    plan = t.plan("web-1", via="admin")
    assert (await t.install("web-1", via="admin", dry_run=True)) == plan
    await t.install("web-1", via="admin")
    assert (await t.status("web-1", via="admin"))["installed"] is not None
    await t.uninstall("web-1", via="admin")
    with pytest.raises(AliasNotAllowedError):
        t.plan("ghost", via="admin")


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


class FakeKeys:
    def __init__(self):
        self.calls = []

    def generate(self, *, force):
        self.calls.append(("gen", force))
        return "ssh-ed25519 AAAA"

    def public_key(self):
        return "ssh-ed25519 AAAA"

    def rotate_stage(self):
        return "ssh-ed25519 NEW"

    def rotate_commit(self):
        self.calls.append("commit")

    def revoke(self):
        pass


async def test_key_admin_clears_revoked_flag(tmp_path):
    w = make_world(tmp_path)
    w.store.write_state({"enabled": False, "panic_locked": True, "key_revoked": True})
    k = app.KeyAdmin(keys=FakeKeys(), store=w.store)
    assert k.rotate() == "ssh-ed25519 NEW" and w.store.read_state()["key_revoked"] is True
    k.rotate(commit=True)
    assert w.store.read_state()["key_revoked"] is False and w.store.read_state()["panic_locked"] is True
    w.store.write_state({"key_revoked": True})
    assert k.generate(force=True).startswith("ssh-ed25519") and w.store.read_state()["key_revoked"] is False
