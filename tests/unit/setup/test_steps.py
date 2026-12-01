"""Simple-model wizard steps over fakes: detect/run/verify idempotence, the only two questions (aliases, TOTP), exact connector text."""
from __future__ import annotations

import pytest

from csb.config.generators.connector import claude_steps
from csb.errors import ConfigError, SetupBlockedError, TunnelError
from csb.ports import CloudflaredInfo, LegacyInventory, LegacyReport, SetupOptions
from tests.fakes.setup import FakeSetupPrompter, mutations
from tests.unit.setup.conftest import Rig

URL = "https://csb.example.org/mcp"


async def prep(rig, *ids):
    ctx = rig.ctx()
    for i in ids:
        await rig.step(i).run(ctx)
    return ctx


async def through_config(rig):
    return await prep(rig, "service_user", "install", "aliases", "executor", "tunnel", "config")


def test_step_ids_and_order_are_amendment_13():
    assert [s.id for s in Rig().steps] == ["legacy", "preflight", "service_user", "install", "cloudflared", "aliases", "executor", "tunnel",
                                           "config", "units", "totp", "connector", "doctor"]


def test_migrate_only_runs_just_legacy():
    assert [s.id for s in Rig(SetupOptions(migrate_only=True)).steps] == ["legacy"]


# ---- legacy
async def test_legacy_clean_host_is_done_and_never_migrates():
    rig = Rig()
    assert (await rig.step("legacy").detect(rig.ctx())).status == "done"
    assert rig.migrate.dry_runs == []


async def test_legacy_found_runs_migration_first_then_done():
    rig = Rig()
    rig.w.legacy = LegacyInventory(("crm",), (), True)
    s, ctx = rig.step("legacy"), rig.ctx()
    assert (await s.detect(ctx)).status == "pending"
    await s.run(ctx)
    assert rig.migrate.dry_runs == [False] and (await s.verify(ctx)).status == "done" and ctx.answers["migrated"] is True


async def test_legacy_requires_root_and_dry_run_is_passed_through():
    rig = Rig()
    rig.w.legacy = LegacyInventory(("crm",), (), True)
    rig.w.root = False
    assert (await rig.step("legacy").detect(rig.ctx())).status == "blocked"
    rig.w.root = True
    ctx = rig.ctx({"dry_run": True})
    assert (await rig.step("legacy").detect(ctx)).status == "pending"  # pending, else the runner never calls run() and no plan is shown
    await rig.step("legacy").run(ctx)
    assert (await rig.step("legacy").verify(ctx)).status == "done"
    assert rig.migrate.dry_runs == [True] and rig.w.legacy.targets == ("crm",)


async def test_legacy_skipped_targets_are_reported_with_reason():
    rig = Rig()
    rig.migrate.report = LegacyReport((), (("crm", "unreachable (timeout); manual cleanup ..."),), (), True)
    rig.w.legacy = LegacyInventory(("crm",), (), True)
    await rig.step("legacy").run(rig.ctx())
    assert any("crm: unreachable" in ln for _t, lines in rig.prompter.notices for ln in lines)


# ---- preflight / service_user / install / cloudflared
async def test_preflight_non_root_blocks_with_exact_sudo_command():
    rig = Rig()
    rig.w.root = False
    st = await rig.step("preflight").detect(rig.ctx())
    assert st.status == "blocked" and st.fix_hint == "sudo csb setup"


async def test_preflight_missing_tools_blocks_and_run_raises():
    rig = Rig()
    rig.w.tools_missing = ["systemd"]
    s = rig.step("preflight")
    assert "systemd" in (await s.detect(rig.ctx())).detail
    with pytest.raises(SetupBlockedError):
        await s.run(rig.ctx())


async def test_service_user_and_install():
    rig = Rig()
    s, ctx = rig.step("service_user"), rig.ctx()
    assert (await s.detect(ctx)).status == "pending"
    await s.run(ctx)
    assert (await s.verify(ctx)).status == "done" and ("ensure_service_user", "csb") in rig.w.calls
    await rig.step("install").run(ctx)
    names = [c[0] for c in rig.w.calls]
    assert names.index("install_tree") < names.index("write_pointers")


async def test_cloudflared_outdated_updates_failure_warns_when_binary_else_raises():
    rig = Rig()
    s, ctx = rig.step("cloudflared"), rig.ctx()
    c = rig.w.cf
    rig.w.cf = CloudflaredInfo(c.binary, "1.0", "2.0", c.cert_pem, c.zones, ())
    assert (await s.detect(ctx)).status == "pending"
    await s.run(ctx)
    assert (await s.detect(ctx)).status == "done"
    rig.w.fail = {"update_cloudflared": TunnelError("offline")}
    await s.run(ctx)
    assert ctx.answers["warnings"]
    rig.w.cf = CloudflaredInfo(None, None, None, None, (), ())
    with pytest.raises(TunnelError):
        await s.run(ctx)


# ---- aliases: the first of the only two questions
async def test_aliases_flag_validated_and_stored():
    rig = Rig()
    s, ctx = rig.step("aliases"), rig.ctx()
    await s.run(ctx)
    assert ctx.answers["aliases"] == ("web", "db") and (await s.verify(ctx)).status == "done" and not rig.prompter.calls
    with pytest.raises(ConfigError):
        await rig.step("aliases").run(rig.ctx(aliases=("nope",)))


async def test_aliases_checklist_comes_from_the_owners_ssh_config_and_empty_blocks():
    rig = Rig(SetupOptions(), FakeSetupPrompter(checklist_pick=["db"]))
    ctx = rig.ctx()
    await rig.step("aliases").run(ctx)
    assert ctx.answers["aliases"] == ("db",) and rig.prompter.calls == [("checklist", "Aliases to expose to the bridge")]
    rig2 = Rig(SetupOptions(), FakeSetupPrompter(checklist_pick=[]))
    with pytest.raises(SetupBlockedError):
        await rig2.step("aliases").run(rig2.ctx())


# ---- executor owner (no question)
async def test_executor_owner_is_sudo_user_default_and_flag_wins_never_asks():
    rig = Rig()
    ctx = rig.ctx()
    await rig.step("executor").run(ctx)
    assert ctx.answers["owner"] == "alice" and not rig.prompter.calls
    ctx2 = rig.ctx(owner="root")
    await rig.step("executor").run(ctx2)
    assert ctx2.answers["owner"] == "root"


# ---- tunnel: reuse/create + DNS + credential into the STATE dir
async def test_tunnel_creates_copies_credential_and_routes_dns():
    rig = Rig()
    s, ctx = rig.step("tunnel"), await prep(rig, "service_user")
    assert (await s.detect(ctx)).status == "pending"
    await s.run(ctx)
    calls = [c[0] for c in rig.w.calls]
    assert calls.index("create_tunnel") < calls.index("copy_tunnel_credentials") < calls.index("route_dns")
    assert ("copy_tunnel_credentials", rig.w.cf.tunnels[0][2], "csb") in rig.w.calls
    assert (await s.verify(ctx)).status == "done" and ctx.answers["hostname"] == "csb.example.org"


async def test_tunnel_reuses_existing_tunnel_and_proposes_hostname_under_yes():
    from pathlib import Path
    rig = Rig(SetupOptions(assume_yes=True))
    c = rig.w.cf
    rig.w.cf = CloudflaredInfo(c.binary, c.version, c.latest, c.cert_pem, ("example.org", "example.net"), (("t0", "id0", Path("/root/.cloudflared/id0.json")),))
    ctx = rig.ctx()
    await rig.step("tunnel").run(ctx)
    assert ctx.answers["tunnel_name"] == "t0" and ctx.answers["hostname"] == "csb-alice.example.org"
    assert not [x for x in rig.w.calls if x[0] == "create_tunnel"]


async def test_tunnel_rerun_when_credential_and_dns_present_does_nothing():
    rig = Rig()
    ctx = await through_config(rig)
    rig.w.calls.clear()
    assert (await rig.step("tunnel").detect(ctx)).status == "done"
    await rig.runner.run(rig.ctx())
    assert [m for m in mutations(rig.w) if m[0] in ("create_tunnel", "copy_tunnel_credentials", "route_dns")] == []


async def test_tunnel_without_login_blocks_with_hint():
    rig = Rig()
    c = rig.w.cf
    rig.w.cf = CloudflaredInfo(c.binary, c.version, c.latest, None, (), ())
    with pytest.raises(SetupBlockedError) as e:
        await rig.step("tunnel").run(rig.ctx())
    assert "cloudflared tunnel login" in e.value.details["fix_hint"]


# ---- config (schema 2, no secrets, no host details)
async def test_config_v2_executor_owner_aliases_names_only_state_relative_paths():
    rig = Rig()
    ctx = await through_config(rig)
    cfg = rig.w.config.cfg
    assert cfg.schema_version == 2 and cfg.executor.owner == "alice" and set(cfg.aliases) == {"web", "db"}
    assert cfg.tunnel.credentials_file == "tunnel-credentials.json" and cfg.auth.provider == "builtin" and cfg.approval.mode == "none"
    text = next(c for c in rig.w.calls if c[0] == "write_config")[3]
    for forbidden in ("host_key", "egress", "target_gate", "key_path", "[vault]", "[ticket]", "/home/"):
        assert forbidden not in text
    assert (await rig.step("config").detect(ctx)).status == "done"


async def test_config_bad_perms_pending_and_rerun_preserves_customisation():
    rig = Rig()
    ctx = await through_config(rig)
    cfg = rig.w.config.cfg.model_copy(update={"bridge": rig.w.config.cfg.bridge.model_copy(update={"idle_auto_off_minutes": 7})})
    from csb.ports import ConfigState
    rig.w.config = ConfigState("ok", cfg)
    await rig.step("config").run(rig.ctx({"aliases": ("web",), "hostname": "csb.example.org", "tunnel_name": "t1", "owner": "alice"}))
    assert rig.w.config.cfg.bridge.idle_auto_off_minutes == 7 and set(rig.w.config.cfg.aliases) == {"web"}
    rig.w.config = ConfigState("bad_perms", None, "owned by csb")
    assert (await rig.step("config").detect(ctx)).status == "pending"


async def test_config_after_migration_is_rewritten_once_with_the_new_install():
    rig = Rig()
    ctx = await through_config(rig)
    ctx.answers["migrated"] = True
    ctx.answers.pop("config_written")
    s = rig.step("config")
    assert (await s.detect(ctx)).status == "pending"
    await s.run(ctx)
    assert (await s.detect(ctx)).status == "done"


# ---- units: daemon + executor units + hardening
async def test_units_install_daemon_and_executor_units_for_the_owner():
    rig = Rig()
    ctx = await through_config(rig)
    await rig.step("units").run(ctx)
    assert ("install_unit", "csb") in rig.w.calls and ("install_executor_units", "alice", "csb") in rig.w.calls
    assert ("harden", False) in rig.w.calls and (await rig.step("units").detect(ctx)).status == "done"


async def test_units_wsl_automount_default_never_changes_and_asks_only_when_exposed():
    rig = Rig(SetupOptions(assume_yes=True))
    rig.w.wsl = rig.w.mnt_exposed = True
    await rig.step("units").run(rig.ctx())
    assert ("harden", False) in rig.w.calls and not [c for c in rig.prompter.calls if c[0] == "confirm"]
    rig2 = Rig(SetupOptions())
    rig2.w.wsl = rig2.w.mnt_exposed = True
    await rig2.step("units").run(rig2.ctx())
    assert ("harden", False) in rig2.w.calls and [c for c in rig2.prompter.calls if c[0] == "confirm"]
    rig3 = Rig(SetupOptions(allow_wsl_automount=True))
    rig3.w.wsl = rig3.w.mnt_exposed = True
    await rig3.step("units").run(rig3.ctx())
    assert ("harden", True) in rig3.w.calls


# ---- totp: the second (and last) question
async def test_totp_qr_terminal_only_and_code_retry_then_block():
    rig = Rig(prompter=FakeSetupPrompter(codes=["000000", "123456"]))
    s, ctx = rig.step("totp"), rig.ctx()
    await s.run(ctx)
    assert rig.prompter.qr == ["otpauth://totp/csb?secret=FAKE"] and (await s.verify(ctx)).status == "done"
    assert ("confirm_totp", "<redacted>") in rig.w.calls
    rig2 = Rig(prompter=FakeSetupPrompter(codes=["1", "2", "3"]))
    with pytest.raises(SetupBlockedError):
        await rig2.step("totp").run(rig2.ctx())


async def test_wizard_asks_only_aliases_and_totp():
    rig = Rig(SetupOptions(hostname="csb.example.org", tunnel_name="t1"), FakeSetupPrompter(checklist_pick=["web", "db"]))
    await rig.runner.run(rig.ctx())
    asked = {m for m, _q in rig.prompter.calls if m not in ("notice", "show_qr", "wait_first_grant")}
    assert asked == {"checklist", "code"}


# ---- connector: exact instructions + first-grant wait, no consent
async def test_connector_prints_exact_claude_text_and_waits_for_first_grant():
    rig = Rig()
    rig.prompter.grant_on_wait = rig.w
    ctx = rig.ctx({"hostname": "csb.example.org"})
    s = rig.step("connector")
    assert (await s.detect(ctx)).status == "pending"
    await s.run(ctx)
    title, lines = rig.prompter.notices[0]
    assert title == "Add the connector in Claude" and tuple(lines) == claude_steps(URL)
    assert rig.prompter.waited == [600] and ctx.answers["first_grant"] is True and (await s.verify(ctx)).status == "done"
    assert rig.w.bridge is True  # granted: stays ON (user switches off), nothing revoked
    assert not [c for c in rig.prompter.calls if c[0] == "confirm"]  # no consent prompt


async def test_connector_timeout_restores_off_and_wizard_still_succeeds():
    rig = Rig()
    ctx = rig.ctx({"hostname": "csb.example.org"})
    s = rig.step("connector")
    await s.run(ctx)
    assert ctx.answers["first_grant"] is False and rig.w.bridge is False and rig.w.executor_on is False
    assert [c[1] for c in rig.w.calls if c[0] == "set_bridge"] == [True, False]
    assert (await s.verify(ctx)).status == "done"


async def test_connector_zero_timeout_does_not_wait_and_ctrl_c_skip_is_false():
    rig = Rig(SetupOptions(first_grant_timeout_s=0))
    ctx = rig.ctx({"hostname": "csb.example.org"})
    await rig.step("connector").run(ctx)
    assert rig.prompter.waited == [] and ctx.answers["first_grant"] is False
    rig2 = Rig(prompter=FakeSetupPrompter(wait_result=False))
    await rig2.step("connector").run(rig2.ctx({"hostname": "h.example.org"}))
    assert rig2.prompter.waited == [600]


async def test_connector_done_when_a_grant_already_exists():
    rig = Rig()
    rig.w.grants = True
    assert (await rig.step("connector").detect(rig.ctx({"hostname": "h.example.org"}))).status == "done"


# ---- doctor + alias probes through the executor
async def test_doctor_probes_every_alias_and_failure_blocks_with_ssh_hint():
    rig = Rig()
    ctx = rig.ctx({"aliases": ("web", "db"), "owner": "alice"})
    s = rig.step("doctor")
    assert (await s.detect(ctx)).status == "pending"  # probes pending
    await s.run(ctx)
    assert [c[1] for c in rig.w.calls if c[0] == "alias_test"] == ["web", "db"] and (await s.verify(ctx)).status == "done"
    rig.w.alias_ok = {"db": False}
    ctx2 = rig.ctx({"aliases": ("web", "db"), "owner": "alice"})
    with pytest.raises(SetupBlockedError) as e:
        await s.run(ctx2)
    assert "ssh db true" in e.value.details["fix_hint"] and "as alice" in e.value.details["fix_hint"]


async def test_doctor_failures_block_and_check_mode_has_no_probe_step():
    rig = Rig()
    rig.w.doctor = ["tunnel: down"]
    with pytest.raises(SetupBlockedError) as e:
        await rig.step("doctor").run(rig.ctx({"aliases": (), "owner": "alice"}))
    assert e.value.details["fix_hint"] == "csb doctor"
    rig2 = Rig()
    assert (await rig2.step("doctor").detect(rig2.ctx(check_only=True))).status == "done"
