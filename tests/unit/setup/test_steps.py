"""Per-step unit tests with fakes: detect / run / verify, failure -> hint, idempotence, security rules."""
from __future__ import annotations

import pytest

from csb.application.setup_steps.base import ConfigState
from csb.errors import ConfigError, SetupBlockedError, TunnelError
from csb.ports import CloudflaredInfo, PendingConsent, SetupOptions
from tests.fakes.setup import FakeSetupPrompter, mutations
from tests.unit.setup.conftest import Rig


async def prep(rig: Rig, *upto: str):
    """Run the named steps (in order) so later ones have their answers."""
    ctx = rig.ctx()
    for sid in upto:
        s = rig.step(sid)
        if (await s.detect(ctx)).status != "done":
            await s.run(ctx)
    return ctx


# ---- preflight (Q4)
async def test_preflight_non_root_blocks_with_exact_sudo_command():
    rig = Rig(); rig.w.root = False
    st = await rig.step("preflight").detect(rig.ctx())
    assert st.status == "blocked" and st.fix_hint == "sudo csb setup"


async def test_preflight_missing_tools_blocks_and_run_raises():
    rig = Rig(); rig.w.tools_missing = ["systemd"]
    s = rig.step("preflight")
    st = await s.detect(rig.ctx())
    assert st.status == "blocked" and "systemd" in st.detail
    with pytest.raises(SetupBlockedError) as e:
        await s.run(rig.ctx())
    assert e.value.details["step"] == "preflight" and e.value.details["fix_hint"]


async def test_preflight_ok():
    assert (await Rig().step("preflight").detect(Rig().ctx())).status == "done"


# ---- service_user / install
async def test_service_user_detect_run_verify():
    rig = Rig(); s, ctx = rig.step("service_user"), rig.ctx()
    assert (await s.detect(ctx)).status == "pending"
    await s.run(ctx)
    assert (await s.verify(ctx)).status == "done" and ("ensure_service_user", "csb") in rig.w.calls


async def test_install_writes_tree_and_pointers():
    rig = Rig(); s, ctx = rig.step("install"), rig.ctx()
    await s.run(ctx)
    names = [c[0] for c in rig.w.calls]
    assert names == ["install_tree", "write_pointers"] and (await s.verify(ctx)).status == "done"


# ---- cloudflared
async def test_cloudflared_outdated_updates_offline_is_done_missing_binary_pending():
    rig = Rig(); s, ctx = rig.step("cloudflared"), rig.ctx()
    c = rig.w.cf
    rig.w.cf = CloudflaredInfo(c.binary, "1.0", "2.0", c.cert_pem, c.zones, ())
    assert (await s.detect(ctx)).status == "pending"
    await s.run(ctx)
    assert (await s.detect(ctx)).status == "done"
    rig.w.cf = CloudflaredInfo(c.binary, "1.0", None, c.cert_pem, c.zones, ())
    assert (await s.detect(ctx)).status == "done"
    rig.w.cf = CloudflaredInfo(None, None, None, None, (), ())
    assert (await s.detect(ctx)).status == "pending"


async def test_cloudflared_update_failure_warns_when_working_binary_else_raises():
    rig = Rig(); s, ctx = rig.step("cloudflared"), rig.ctx()
    rig.w.fail = {"update_cloudflared": TunnelError("offline")}
    await s.run(ctx)
    assert ctx.answers["warnings"]
    c = rig.w.cf
    rig.w.cf = CloudflaredInfo(None, None, None, None, (), ())
    with pytest.raises(TunnelError):
        await s.run(ctx)


# ---- aliases
async def test_aliases_flag_validated_and_stored():
    rig = Rig(); s, ctx = rig.step("aliases"), rig.ctx()
    await s.run(ctx)
    assert ctx.answers["aliases"] == ("web", "db") and (await s.verify(ctx)).status == "done"
    with pytest.raises(ConfigError):
        await s.run(rig.ctx(aliases=("nope",)))


async def test_aliases_checklist_nothing_preselected_and_empty_blocks():
    rig = Rig(SetupOptions(), FakeSetupPrompter(checklist_pick=["db"]))
    ctx = rig.ctx(); s = rig.step("aliases")
    await s.run(ctx)
    assert ctx.answers["aliases"] == ("db",)
    rig2 = Rig(SetupOptions())
    with pytest.raises(SetupBlockedError):
        await rig2.step("aliases").run(rig2.ctx())


# ---- tunnel (Q2, Q5)
async def test_tunnel_creates_when_cert_and_proposes_first_zone_under_yes():
    rig = Rig(SetupOptions(assume_yes=True)); s, ctx = rig.step("tunnel"), rig.ctx()
    await s.run(ctx)
    assert ctx.answers["hostname"] == "csb-alice.example.com" and ("create_tunnel", "csb-alice") in rig.w.calls
    assert not [c for c in rig.prompter.calls if c[0] == "text"]


async def test_tunnel_enter_accepts_proposal_interactively_and_reuses_existing():
    rig = Rig(SetupOptions())
    c = rig.w.cf
    rig.w.cf = CloudflaredInfo(c.binary, c.version, c.latest, c.cert_pem, ("example.com", "example.org"), (("t0", "id0", __import__("pathlib").Path("/r/t0.json")),))
    ctx = rig.ctx(); await rig.step("tunnel").run(ctx)
    assert ctx.answers["hostname"] == "csb-alice.example.com" and ctx.answers["tunnel_name"] == "t0"
    assert not [x for x in rig.w.calls if x[0] == "create_tunnel"] and [x for x in rig.prompter.calls if x[0] == "text"]


async def test_tunnel_without_login_blocks_with_hint():
    rig = Rig(); c = rig.w.cf
    rig.w.cf = CloudflaredInfo(c.binary, c.version, c.latest, None, (), ())
    with pytest.raises(SetupBlockedError) as e:
        await rig.step("tunnel").run(rig.ctx(tunnel_name=None))
    assert "cloudflared tunnel login" in e.value.details["fix_hint"]


# ---- hostkeys
async def test_hostkeys_match_pins_silently():
    rig = Rig(); ctx = await prep(rig, "aliases")
    await rig.step("hostkeys").run(ctx)
    assert set(ctx.answers["hostkeys"]) == {"web", "db"} and not rig.prompter.calls


@pytest.mark.parametrize("status", ["mismatch", "unknown"])
async def test_hostkeys_mismatch_default_no_and_yes_never_pins(status):
    rig = Rig(); rig.w.hostkey_status = status
    ctx = await prep(rig, "aliases")
    with pytest.raises(SetupBlockedError):
        await rig.step("hostkeys").run(ctx)  # confirm default False
    rig2 = Rig(SetupOptions(aliases=("web",), assume_yes=True), FakeSetupPrompter(confirms={"Pin": True})); rig2.w.hostkey_status = status
    ctx2 = await prep(rig2, "aliases")
    with pytest.raises(SetupBlockedError):
        await rig2.step("hostkeys").run(ctx2)
    rig3 = Rig(SetupOptions(aliases=("web",)), FakeSetupPrompter(confirms={"Pin": True})); rig3.w.hostkey_status = status
    ctx3 = await prep(rig3, "aliases")
    await rig3.step("hostkeys").run(ctx3)
    assert "web" in ctx3.answers["hostkeys"]


# ---- config / creds / dns / egress
async def _through_config(rig):
    return await prep(rig, "aliases", "tunnel", "hostkeys", "config")


async def test_config_generated_valid_builtin_cli_grant_egress_and_idempotent():
    rig = Rig(); ctx = await _through_config(rig)
    cfg = rig.w.config.cfg
    assert cfg.auth.provider == "builtin" and cfg.approval.grant_channels == ("cli",)
    assert cfg.tunnel.hostname == "csb.example.com" and set(cfg.aliases) == {"web", "db"}
    assert all(a.egress_cidrs == ("198.51.100.7/32",) and a.host_key for a in cfg.aliases.values())
    assert (await rig.step("config").detect(ctx)).status == "done"
    wc = [c for c in rig.w.calls if c[0] == "write_config"][0]
    assert wc[1] == "csb" and "password" not in wc[3]


async def test_config_bad_perms_or_placeholder_is_pending():
    rig = Rig(); ctx = await prep(rig, "aliases", "tunnel", "hostkeys")
    rig.w.config = ConfigState("bad_perms", None, "owned by csb")
    st = await rig.step("config").detect(ctx)
    assert st.status == "pending" and "owned by csb" in st.detail


async def test_config_rerun_preserves_customisation():
    rig = Rig(); ctx = await _through_config(rig)
    import dataclasses
    cfg = rig.w.config.cfg.model_copy(update={"bridge": rig.w.config.cfg.bridge.model_copy(update={"idle_auto_off_minutes": 7})})
    rig.w.config = ConfigState("ok", cfg)
    await rig.step("config").run(ctx)
    assert rig.w.config.cfg.bridge.idle_auto_off_minutes == 7


async def test_creds_dns_use_ports_and_are_idempotent():
    rig = Rig(); ctx = await _through_config(rig)
    for sid in ("creds", "dns"):
        s = rig.step(sid)
        assert (await s.detect(ctx)).status == "pending"
        await s.run(ctx)
        assert (await s.verify(ctx)).status == "done"
    assert ("route_dns", "t1", "csb.example.com") in rig.w.calls
    n = len(mutations(rig.w))
    for sid in ("creds", "dns"):
        assert (await rig.step(sid).detect(ctx)).status == "done"
    assert len(mutations(rig.w)) == n


async def test_egress_change_rewrites_from_and_unknown_blocks():
    rig = Rig(); ctx = await _through_config(rig)
    s = rig.step("egress")
    assert (await s.detect(ctx)).status == "done"
    rig.w.egress = "203.0.113.9"
    assert (await s.detect(ctx)).status == "pending"
    await s.run(ctx)
    assert all(a.egress_cidrs == ("203.0.113.9/32",) for a in rig.w.config.cfg.aliases.values())
    rig.w.egress = None
    st = await s.detect(ctx)
    assert st.status == "blocked" and st.fix_hint


# ---- unit / harden
async def test_unit_and_harden_default_never_changes_automount():
    rig = Rig(SetupOptions(assume_yes=True)); rig.w.wsl = rig.w.mnt_exposed = True
    ctx = rig.ctx()
    await rig.step("unit").run(ctx); await rig.step("harden").run(ctx)
    assert ("harden", False) in rig.w.calls and not [c for c in rig.prompter.calls if c[0] == "confirm"]


async def test_harden_asks_only_on_wsl_exposed_default_no_flag_allows():
    rig = Rig(SetupOptions()); rig.w.wsl = rig.w.mnt_exposed = True
    await rig.step("harden").run(rig.ctx())
    assert ("harden", False) in rig.w.calls
    rig2 = Rig(SetupOptions(allow_wsl_automount=True)); rig2.w.wsl = rig2.w.mnt_exposed = True
    await rig2.step("harden").run(rig2.ctx())
    assert ("harden", True) in rig2.w.calls
    rig3 = Rig(SetupOptions())
    await rig3.step("harden").run(rig3.ctx())
    assert not rig3.prompter.calls


# ---- daemon (Q1) / keys / totp
async def test_daemon_start_unlocked_creates_or_unlocks_via_port_only():
    rig = Rig(); s, ctx = rig.step("daemon"), rig.ctx()
    assert (await s.detect(ctx)).status == "pending"
    await s.run(ctx)
    assert (await s.verify(ctx)).status == "done" and ("start_unlocked", "<redacted>") in rig.w.calls
    assert "Choose" in rig.prompter.calls[0][1]
    rig2 = Rig(); rig2.w.vault = True; rig2.w.daemon_up = True
    await rig2.step("daemon").run(rig2.ctx())
    assert rig2.prompter.calls[0][0] == "secret" and "Unlock" in rig2.prompter.calls[0][1]  # single entry, not twice


async def test_keys_generated_in_daemon():
    rig = Rig(); s, ctx = rig.step("keys"), rig.ctx()
    await s.run(ctx)
    assert (await s.verify(ctx)).status == "done" and ("ensure_keys",) in rig.w.calls


async def test_totp_qr_terminal_only_and_code_retry_then_block():
    rig = Rig(prompter=FakeSetupPrompter(codes=["000000", "123456"])); s, ctx = rig.step("totp"), rig.ctx()
    await s.run(ctx)
    assert rig.prompter.qr == ["otpauth://totp/csb?secret=FAKE"] and (await s.verify(ctx)).status == "done"
    assert not any("FAKE" in str(c) or "123456" in str(c) for c in rig.w.calls)
    rig2 = Rig(prompter=FakeSetupPrompter(codes=["1", "2", "3"]))
    with pytest.raises(SetupBlockedError):
        await rig2.step("totp").run(rig2.ctx())


# ---- targets / aliastest
async def test_targets_confirm_default_yes_decline_skips_and_yes_installs():
    rig = Rig(prompter=FakeSetupPrompter(confirms={"Install on db": False})); ctx = await prep(rig, "aliases")
    s = rig.step("targets")
    assert (await s.detect(ctx)).status == "pending"
    await s.run(ctx)
    assert rig.w.installed == {"web"} and ctx.answers["targets_declined"] == ["db"]
    assert (await s.verify(ctx)).status == "done"
    rig2 = Rig(SetupOptions(aliases=("web",), assume_yes=True)); ctx2 = await prep(rig2, "aliases")
    await rig2.step("targets").run(ctx2)
    assert rig2.w.installed == {"web"} and not rig2.prompter.calls


async def test_aliastest_fail_blocks_with_hint():
    rig = Rig(); ctx = await prep(rig, "aliases"); rig.w.installed = {"web", "db"}; rig.w.alias_ok = False
    s = rig.step("aliastest")
    assert (await s.detect(ctx)).status == "pending"
    with pytest.raises(SetupBlockedError) as e:
        await s.run(ctx)
    assert e.value.details["fix_hint"].startswith("csb alias test")
    rig.w.alias_ok = True
    assert (await s.detect(ctx)).status == "done"


# ---- connector (Q3, consent)
async def _conn(rig, **kw):
    ctx = rig.ctx(**kw); ctx.answers["hostname"] = "csb.example.com"
    return rig.step("connector"), ctx


async def test_connector_url_and_consent_shows_name_and_ip_default_no_never_auto():
    pc = PendingConsent("rid1", "Claude", "198.51.100.5")
    rig = Rig(SetupOptions(assume_yes=True), FakeSetupPrompter(consent=pc))
    rig.w.consents = [pc]
    s, ctx = await _conn(rig)
    await s.run(ctx)
    assert ctx.answers["connector_url"] == "https://csb.example.com/mcp"
    (title, lines), = rig.prompter.notices
    assert "URL: https://csb.example.com/mcp" in lines and "Claude Desktop" in title + " ".join(lines)
    q = [c[1] for c in rig.prompter.calls if c[0] == "confirm" and "Approve" in c[1]]
    assert q == ["Approve Claude from 198.51.100.5?"]
    assert ("decide_consent", "rid1", False) in rig.w.calls and ctx.answers["consent"] == "denied"  # default N even with --yes


async def test_connector_approve_yes_and_unknown_ip():
    pc = PendingConsent("rid2", "Claude", None)
    rig = Rig(SetupOptions(), FakeSetupPrompter(consent=pc, confirms={"Approve": True}))
    s, ctx = await _conn(rig)
    await s.run(ctx)
    assert ("decide_consent", "rid2", True) in rig.w.calls
    assert any("unknown IP" in c[1] for c in rig.prompter.calls)


async def test_connector_timeout_and_skip_consent_decide_nothing():
    rig = Rig(); s, ctx = await _conn(rig)  # no pending => wait returns None
    await s.run(ctx)
    assert ctx.answers["consent"] == "skipped" and rig.prompter.waited == [300]
    assert (await s.verify(ctx)).status == "done" and not [c for c in rig.w.calls if c[0] == "decide_consent"]
    rig2 = Rig(SetupOptions(skip_consent=True)); s2, ctx2 = await _conn(rig2, skip_consent=True)
    await s2.run(ctx2)
    assert rig2.prompter.waited == [] and ctx2.answers["consent"] == "skipped"


# ---- doctor
async def test_doctor_failures_block_with_hint_and_clean_is_done():
    rig = Rig(); s, ctx = rig.step("doctor"), rig.ctx()
    assert (await s.detect(ctx)).status == "done"
    rig.w.doctor = ["tunnel down"]
    assert (await s.detect(ctx)).status == "pending"
    with pytest.raises(SetupBlockedError) as e:
        await s.run(ctx)
    assert e.value.details["fix_hint"] == "csb doctor"
