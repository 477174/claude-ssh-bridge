"""MigrateLegacy use case: fail-safe order, always-forced TOTP re-enrolment, credential into the state dir, config v1 -> v2, events,
dry run, decline, idempotency. Cleaner/files are fakes (the real cleaner has its own tests)."""
from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path

import pytest

from csb.application.migrate_legacy import MigrateLegacy, v1_to_v2
from csb.config.schema import Config
from csb.errors import MigrationError
from csb.events import GrantsRevoked, LegacyCleaned
from csb.ports import LegacyInventory, LegacyReport, SetupContext, SetupOptions
from tests.fakes.ports import FakeClock, FakeEventBus
from tests.fakes.setup import FakeHostProvisioner, FakeSetupHost, FakeSetupPrompter, World

V1 = '''
schema_version = 1
[server]
service_user = "csb"
port = 8765
[bridge]
idle_auto_off_minutes = 30
egress_check_url = "https://ip.example.invalid"
[auth]
provider = "builtin"
[auth.builtin]
totp_label = "csb-demo"
totp_secret_file = "/home/csb/.local/state/csb/totp.secret"
store_path = "/home/csb/.local/state/csb/oauth.db"
require_cli_consent_for_new_client = true
consent_scope = "grant"
revoke_grants_on_off = true
session_max_age_days = 14
[tunnel]
provider = "cloudflare"
hostname = "csb-demo.example.com"
name = "csb-demo"
credentials_file = "/home/csb/.config/csb/tunnel-credentials.json"
[ssh]
key_path = "/home/csb/.local/state/csb/ssh/id_ed25519"
known_hosts_path = "/home/csb/.local/state/csb/ssh/known_hosts"
[vault]
dir = "/home/csb/.local/state/csb/vault"
[ticket]
key_dir = "/home/csb/.local/state/csb/tickets"
[approval]
mode = "first_wins"
grant_channels = ["cli"]
ttl_s = 60
[audit]
path = "/home/csb/.local/state/csb/audit.jsonl"
[aliases.crm_server_connect]
host = "198.51.100.9"
user = "root"
port = 22
host_key_fingerprint = "SHA256:abc"
host_key = "ssh-ed25519 AAAA"
egress_cidrs = ["198.51.100.7/32"]
target_gate = true
read_patterns = ["ls /var/log/*"]
[aliases.web_two]
host = "198.51.100.20"
user = "root"
target_gate = true
'''


def test_v1_to_v2_drops_removed_keeps_aliases_names_and_read_patterns_and_is_valid():
    out = v1_to_v2(V1, owner="root")
    raw = tomllib.loads(out)
    cfg = Config.model_validate(raw)
    assert cfg.schema_version == 2 and cfg.executor.owner == "root" and cfg.server.service_user == "csb"
    assert set(cfg.aliases) == {"crm_server_connect", "web_two"}
    assert cfg.aliases["crm_server_connect"].read_patterns == ("ls /var/log/*",)
    assert cfg.tunnel.hostname == "csb-demo.example.com" and cfg.tunnel.credentials_file == "tunnel-credentials.json"
    assert cfg.bridge.idle_auto_off_minutes == 30 and cfg.auth.builtin.session_max_age_days == 14 and cfg.auth.builtin.totp_label == "csb-demo"
    assert cfg.auth.builtin.totp_secret_file == "totp.secret" and cfg.auth.builtin.store_path == "oauth.db" and cfg.audit.path == "audit.jsonl"
    assert cfg.approval.mode == "none" and cfg.approval.ttl_s == 60  # invalid old mode dropped, valid keys kept
    for gone in ("host_key", "egress", "target_gate", "vault", "ticket", "key_path", "consent", "/home/csb"):
        assert gone not in out


def test_v1_to_v2_refuses_unconvertible_configs():
    with pytest.raises(MigrationError):
        v1_to_v2("schema_version = 1\n", owner="root")  # no tunnel/auth
    with pytest.raises(MigrationError):
        v1_to_v2("not = [toml", owner="root")
    with pytest.raises(MigrationError):  # an alias name v2 forbids is never silently dropped
        v1_to_v2(V1.replace("crm_server_connect", "-bad"), owner="root")


@dataclass
class _Old:
    path: Path
    text: str


class FakeFiles:
    def __init__(self, old: _Old | None, cred: Path | None, log: list) -> None:
        self.old, self.cred, self.log, self.installed = old, cred, log, {}

    def old_config(self, ctx_config): return self.old
    def old_credentials(self, inv): return self.cred

    def backup_config(self, old):
        self.log.append("backup_config")
        return old.path.with_name(old.path.name + ".v1.bak")

    def install_config(self, path, text, service_user):
        self.log.append("install_config")
        self.installed[path] = text

    reloc = None

    def needs_relocation(self, ctx_config): return self.reloc is not None
    def relocate_config(self, ctx_config): return self.reloc

    def retire_config(self, old, new_path):
        self.log.append(("retire_config", old.path != new_path))


class FakeCleaner:
    def __init__(self, log, report):
        self.log, self.report, self.calls = log, report, []

    async def clean(self, inv, *, owner, dry_run):
        self.log.append("clean_dry" if dry_run else "clean")
        self.calls.append((inv, owner, dry_run))
        return self.report


class Rig:
    def __init__(self, *, inv=None, report=None, old=True, yes=True, cred=Path("/home/csb/.config/csb/tunnel-credentials.json"), confirm=True):
        self.log: list = []
        self.w = World(user=True, owner="root")
        self.w.legacy = inv or LegacyInventory(("crm_server_connect",), (Path("/home/csb/.local/state/csb/totp.secret"),), True)
        self.bus, self.clock = FakeEventBus(), FakeClock()
        self.prompter = FakeSetupPrompter(confirms={"Migrate": confirm})
        self.report = report or LegacyReport(("crm_server_connect",), (("farma", "unreachable"),),
                                             (Path("/home/csb/.local/state/csb/vault"), Path("/home/csb/.local/state/csb/totp.secret"),
                                              Path("/home/csb/.config/csb/tunnel-credentials.json")), True)
        self.cleaner = FakeCleaner(self.log, self.report)
        self.files = FakeFiles(_Old(Path("/home/csb/.config/csb/config.toml"), V1) if old else None, cred, self.log)
        self.prov = FakeHostProvisioner(self.w)
        prov = self.prov
        orig = prov.copy_tunnel_credentials
        prov.copy_tunnel_credentials = lambda src, user: (self.log.append("copy_credentials"), orig(src, user))[1]

        async def stop():
            self.log.append("stop")

        async def revoke():
            self.log.append("revoke")
            return 3

        self.uc = MigrateLegacy(host=FakeSetupHost(self.w), cleaner=self.cleaner, prov=prov, files=self.files, bus=self.bus, clock=self.clock,
                                prompter=self.prompter, stop_services=stop, revoke_all=revoke)
        self.ctx = SetupContext(SetupOptions(assume_yes=yes), Path("/etc/csb/config.toml"), {})


async def test_order_is_failsafe_stop_revoke_credential_clean_then_config_last():
    r = Rig()
    rep = await r.uc.run(r.ctx)
    assert r.log == ["stop", "revoke", "copy_credentials", "clean", "backup_config", "install_config", ("retire_config", True)]
    assert rep is r.report and r.ctx.answers["migrated"] is True and r.ctx.answers["migration_skipped"] == [("farma", "unreachable")]
    assert ("copy_tunnel_credentials", Path("/home/csb/.config/csb/tunnel-credentials.json"), "csb") in r.w.calls
    new = Config.model_validate(tomllib.loads(r.files.installed[Path("/etc/csb/config.toml")]))
    assert new.executor.owner == "root"  # owner = SUDO_USER else root


async def test_events_grants_revoked_migration_and_one_legacy_cleaned_per_artefact():
    r = Rig()
    await r.uc.run(r.ctx)
    revoked = [e for e in r.bus.published if isinstance(e, GrantsRevoked)]
    assert [(e.reason, e.count) for e in revoked] == [("migration", 3)]
    cleaned = [(e.kind, e.ref) for e in r.bus.published if isinstance(e, LegacyCleaned)]
    assert cleaned == [("target", "crm_server_connect"), ("local_path", "/home/csb/.local/state/csb/vault"),
                       ("totp_seed", "/home/csb/.local/state/csb/totp.secret"), ("local_path", "/home/csb/.config/csb/tunnel-credentials.json")]


async def test_totp_seed_always_discarded_and_reported():
    r = Rig()
    rep = await r.uc.run(r.ctx)
    assert rep.totp_reset is True
    assert any("TOTP" in ln and "new one" in ln for _t, lines in r.prompter.notices for ln in lines)


async def test_clean_host_is_noop():
    r = Rig(inv=LegacyInventory((), (), False))
    assert await r.uc.run(r.ctx) is None and r.log == [] and r.bus.published == []


async def test_dry_run_changes_nothing():
    r = Rig()
    rep = await r.uc.run(r.ctx, dry_run=True)
    assert r.log == ["clean_dry"] and r.bus.published == [] and rep is r.report
    assert not [c for c in r.w.calls if c[0] == "copy_tunnel_credentials"] and r.files.installed == {} and r.ctx.answers == {}


async def test_declined_confirmation_aborts_before_anything_is_touched():
    r = Rig(yes=False, confirm=False)
    with pytest.raises(MigrationError, match="declined"):
        await r.uc.run(r.ctx)
    assert r.log == [] and r.bus.published == []
    r2 = Rig(yes=False, confirm=True)
    await r2.uc.run(r2.ctx)
    assert "clean" in r2.log and [c for c in r2.prompter.calls if c[0] == "confirm"]  # one confirmation unless --yes
    r3 = Rig(yes=True)
    await r3.uc.run(r3.ctx)
    assert not [c for c in r3.prompter.calls if c[0] == "confirm"]


async def test_cleaner_failure_keeps_old_config_so_rerun_finishes_the_job():
    r = Rig()

    async def boom(inv, *, owner, dry_run):
        raise MigrationError("cannot remove x", path="x")

    r.cleaner.clean = boom
    with pytest.raises(MigrationError):
        await r.uc.run(r.ctx)
    assert r.files.installed == {} and "install_config" not in r.log  # config is converted LAST


async def test_no_old_config_means_no_conversion_and_no_credential_copy_without_source():
    r = Rig(old=False, cred=None, inv=LegacyInventory((), (Path("/home/csb/.local/state/csb/vault"),), False))
    await r.uc.run(r.ctx)
    assert "install_config" not in r.log and "copy_credentials" not in r.log and "clean" in r.log


async def test_credential_not_copied_when_service_user_missing():
    r = Rig()
    r.w.user = False
    await r.uc.run(r.ctx)
    assert "copy_credentials" not in r.log


async def test_rerun_after_success_is_noop():
    r = Rig()
    await r.uc.run(r.ctx)
    r.w.legacy = LegacyInventory((), (), False)  # what the scan reports once config is v2 and artefacts are gone
    r.log.clear()
    assert await r.uc.run(r.ctx) is None and r.log == []


async def test_unusable_old_credential_does_not_block_the_migration():
    """Regression: a credential shredded by a failed first `csb on` (zero bytes) blocked the whole migration at step 'creds'."""
    from csb.errors import SetupBlockedError
    r = Rig()

    def boom(src, user):
        raise SetupBlockedError("unreadable tunnel credentials", step="creds", fix_hint="x")
    r.prov.copy_tunnel_credentials = boom
    await r.uc.run(r.ctx)
    assert "clean" in r.log and "install_config" in r.log and r.ctx.answers["migrated"] is True
    assert any("unusable" in t for t, _l in r.prompter.notices)


def test_v1_to_v2_drops_a_list_whose_item_the_new_schema_rejects():
    """Regression (real machine): v1 approval.channels = ["elicitation", "cli"] made the whole migration fail with approval.channels.0."""
    out = v1_to_v2(V1.replace('[approval]\nmode', '[approval]\nchannels = ["elicitation", "cli"]\nmode'), owner="root")
    assert Config.model_validate(tomllib.loads(out)).schema_version == 2 and "elicitation" not in out


async def test_untrusted_config_is_relocated_even_on_a_clean_host():
    r = Rig(inv=LegacyInventory((), (), False))
    r.files.reloc = Path("/home/csb/.config/csb/config.toml")
    assert r.uc.needs_relocation(r.ctx)
    assert await r.uc.run(r.ctx) is None and r.ctx.answers["config_relocated_from"] == "/home/csb/.config/csb/config.toml"
    r2 = Rig(inv=LegacyInventory((), (), False))
    r2.files.reloc = Path("/x")
    await r2.uc.run(r2.ctx, dry_run=True)
    assert "config_relocated_from" not in r2.ctx.answers
