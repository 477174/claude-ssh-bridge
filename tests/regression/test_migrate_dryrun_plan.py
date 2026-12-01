"""Regression: on a host with the OLD layout (pointer + v1 config in the service user's home, vault/plaintext/ticket leftovers, csb blocks on
both targets) `csb migrate --dry-run` reported "done (unchanged)" with no plan, because Legacy.detect returned done in dry-run, so the runner
never called run(). Dry-run must plan every action; a truly clean host must still be done."""
from __future__ import annotations

from pathlib import Path

from csb.adapters.legacy_cleaner import SystemLegacyCleaner, scan_legacy
from csb.application.migrate_legacy import MigrateLegacy
from csb.application.setup_steps import default_steps
from csb.ports import LegacyInventory, SetupContext, SetupOptions
from tests.fakes.ports import FakeClock, FakeEventBus
from tests.fakes.setup import (
    FakeHostProvisioner,
    FakeSetupHost,
    FakeSetupPrompter,
    FakeTarget,
    World,
    make_world_fakes,
)
from tests.unit.setup.test_legacy_cleaner import BLOCK, ORIG
from tests.unit.setup.test_scan_legacy import machine


async def _legacy_step(w, prompter, uc):
    probe, prov, daemon, host = make_world_fakes(w)[1:]
    opts = SetupOptions(migrate_only=True, assume_yes=True)
    host.legacy_found = lambda: scan  # type: ignore[method-assign]
    return next(s for s in default_steps(probe, prov, daemon, prompter, opts, host=host, migrate=uc) if s.id == "legacy"), opts


class _NoFiles:
    def needs_relocation(self, _p): return False


async def test_dry_run_on_old_layout_plans_every_target_and_local_artefact(tmp_path):
    global scan
    home, state, conf = machine(tmp_path)
    ptr = tmp_path / "config-path"
    ptr.write_text(str(conf / "config.toml"))
    scan = scan_legacy(tmp_path / "etc" / "config.toml", pointer=ptr, service_home=home)  # new default path absent, as on the real machine
    targets = {a: FakeTarget(ORIG) for a in scan.targets}
    assert BLOCK in ORIG and set(targets) == {"crm_server_connect", "web_two"}

    async def run(alias, remote):
        return await targets[alias].run(alias, remote)
    w, prompter = World(user=True, owner="root"), FakeSetupPrompter()
    w.legacy = scan

    async def noop():
        return 0
    uc = MigrateLegacy(host=FakeSetupHost(w), cleaner=SystemLegacyCleaner(lambda _o: run, FakeClock()), prov=FakeHostProvisioner(w), files=_NoFiles(),  # type: ignore[arg-type]
                       bus=FakeEventBus(), clock=FakeClock(), prompter=prompter, stop_services=noop, revoke_all=noop)
    step, opts = await _legacy_step(w, prompter, uc)
    ctx = SetupContext(opts, tmp_path / "etc" / "config.toml", {"dry_run": True})
    assert (await step.detect(ctx)).status == "pending"
    await step.run(ctx)
    assert (await step.verify(ctx)).status == "done"
    text = "\n".join(ln for _t, lines in prompter.notices for ln in lines)
    for a in targets:
        assert f"would clean target {a}" in text
    for name in ("vault", "tickets", "ssh/id_ed25519", "totp.secret", "tunnel-credentials.json"):
        assert f"would delete {state / name}" in text or f"would delete {conf / name}" in text
    assert all(t.authorized_keys == ORIG and t.files == {} and t.root_files for t in targets.values())  # nothing changed


async def test_truly_clean_host_is_done_without_plan(tmp_path):
    global scan
    scan = scan_legacy(tmp_path / "none.toml", pointer=None, service_home=tmp_path / "home")
    assert scan == LegacyInventory((), (), False)
    w, prompter = World(user=True, owner="root"), FakeSetupPrompter()
    step, opts = await _legacy_step(w, prompter, None)
    assert (await step.detect(SetupContext(opts, Path("/x"), {"dry_run": True}))).status == "done"
