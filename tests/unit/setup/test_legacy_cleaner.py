"""LegacyCleaner (Amendment 13 §8): authorized_keys safety (byte-identical non-csb lines, backup, restore-on-mismatch), unreachable targets,
local deletion confinement, idempotency, dry run. Remote side = tests.fakes.setup.FakeTarget."""
from __future__ import annotations

import os

import pytest

from csb.adapters.legacy_cleaner import SystemLegacyCleaner, strip_csb_blocks
from csb.errors import MigrationError
from csb.ports import LegacyInventory
from tests.fakes.ports import FakeClock
from tests.fakes.setup import FakeTarget

USER1 = b"ssh-ed25519 AAAAuser1 alice@laptop\n"
USER2 = b'command="/bin/false",no-pty ssh-rsa AAAAuser2 backup\n'
ODD = b"  # keep me exactly\t\n\nssh-ed25519 AAAAuser3 trailing-ws   \n"
BLOCK = (b"# BEGIN csb-bridge crm\nfrom=\"198.51.100.10\",restrict,command=\"/usr/local/sbin/csb-gate\" ssh-ed25519 AAAAbridge csb-bridge\n"
         b"# END csb-bridge crm\n")
ORIG = USER1 + BLOCK + USER2 + ODD
CLEAN = USER1 + USER2 + ODD


def cleaner(targets: dict[str, FakeTarget], tmp_path=None, roots=()):
    async def run(alias, remote):
        return await targets[alias].run(alias, remote)
    return SystemLegacyCleaner(lambda _owner: run, FakeClock(), roots=roots)


def inv(*targets, paths=()):
    return LegacyInventory(tuple(targets), tuple(paths), True)


def test_strip_blocks_only_removes_marked_lines_and_refuses_unterminated():
    assert strip_csb_blocks(ORIG) == (CLEAN, 1)
    assert strip_csb_blocks(CLEAN) == (CLEAN, 0)
    assert strip_csb_blocks(BLOCK + BLOCK.replace(b"crm", b"db"))[0] == b""
    with pytest.raises(ValueError):
        strip_csb_blocks(USER1 + b"# BEGIN csb-bridge crm\n" + USER2)
    assert strip_csb_blocks(b"# BEGIN csb-bridgeX\n" + USER1) == (b"# BEGIN csb-bridgeX\n" + USER1, 0)  # marker must be exact


async def test_clean_removes_block_and_gate_non_csb_lines_byte_identical_and_backup_exists():
    t = FakeTarget(ORIG)
    rep = await cleaner({"crm": t}).clean(inv("crm"), owner="root", dry_run=False)
    assert rep.cleaned_targets == ("crm",) and rep.skipped_targets == ()
    assert t.authorized_keys == CLEAN  # every non-csb line (incl. odd whitespace/blank lines) byte-identical
    assert [v for k, v in t.files.items() if k.startswith("authorized_keys.csb-migrate-bak.")] == [ORIG]  # backup = the original, byte for byte
    assert t.root_files == set()  # csb-gate, /etc/csb/gate.conf, ticket.key, nonces


async def test_mismatch_after_write_restores_backup_and_reports_skipped():
    t = FakeTarget(ORIG, corrupt_write=lambda b: b.replace(USER2, b""))  # the write would drop a non-csb line
    rep = await cleaner({"crm": t}).clean(inv("crm"), owner="root", dry_run=False)
    assert rep.cleaned_targets == () and rep.skipped_targets[0][0] == "crm" and "restored" in rep.skipped_targets[0][1]
    assert t.authorized_keys == ORIG  # restored byte-identical
    assert t.root_files  # nothing else touched


async def test_failed_restore_is_reported_loudly_with_backup_name():
    t = FakeTarget(ORIG, corrupt_write=lambda b: b[:-5], break_restore=True)
    rep = await cleaner({"crm": t}).clean(inv("crm"), owner="root", dry_run=False)
    assert "RESTORE FAILED" in rep.skipped_targets[0][1] and "authorized_keys.csb-migrate-bak." in rep.skipped_targets[0][1]


async def test_backup_failure_leaves_target_untouched():
    t = FakeTarget(ORIG, fail_backup=True)
    rep = await cleaner({"crm": t}).clean(inv("crm"), owner="root", dry_run=False)
    assert rep.skipped_targets[0][1].startswith("backup failed") and t.authorized_keys == ORIG and t.root_files


async def test_unreachable_target_skipped_with_manual_commands_local_cleanup_still_proceeds(tmp_path):
    secret = tmp_path / "vault.json"
    secret.write_text("x")
    t = FakeTarget(ORIG, reachable=False)
    rep = await cleaner({"crm": t}).clean(inv("crm", paths=[secret]), owner="root", dry_run=False)
    why = rep.skipped_targets[0][1]
    assert "unreachable" in why and "rm -f /usr/local/sbin/csb-gate" in why and "# BEGIN csb-bridge" in why
    assert not secret.exists() and rep.removed_paths == (secret,)


async def test_unterminated_block_is_left_untouched():
    bad = USER1 + b"# BEGIN csb-bridge crm\nssh-ed25519 AAAA x\n" + USER2
    t = FakeTarget(bad)
    rep = await cleaner({"crm": t}).clean(inv("crm"), owner="root", dry_run=False)
    assert "unterminated" in rep.skipped_targets[0][1] and t.authorized_keys == bad


async def test_gate_removal_failure_is_reported_but_authorized_keys_stays_clean():
    t = FakeTarget(ORIG, fail_gate=True)
    rep = await cleaner({"crm": t}).clean(inv("crm"), owner="root", dry_run=False)
    assert rep.cleaned_targets == () and "authorized_keys cleaned but gate files not removed" in rep.skipped_targets[0][1]
    assert t.authorized_keys == CLEAN


async def test_idempotent_second_run_changes_nothing_and_makes_no_new_backup():
    t = FakeTarget(ORIG)
    c = cleaner({"crm": t})
    await c.clean(inv("crm"), owner="root", dry_run=False)
    baks = dict(t.files)
    rep = await c.clean(inv("crm"), owner="root", dry_run=False)
    assert rep.cleaned_targets == ("crm",) and t.authorized_keys == CLEAN and t.files == baks


async def test_dry_run_changes_nothing_anywhere(tmp_path):
    secret = tmp_path / "vault.json"
    secret.write_text("x")
    t = FakeTarget(ORIG)
    rep = await cleaner({"crm": t}).clean(inv("crm", paths=[secret]), owner="root", dry_run=True)
    assert rep.cleaned_targets == ("crm",) and rep.removed_paths == (secret,)
    assert t.authorized_keys == ORIG and t.files == {} and t.root_files and secret.exists()
    assert not any("rm -f" in c or "printf" in c or c.startswith("cp") for c in t.log)


async def test_multiple_targets_are_independent():
    a, b = FakeTarget(ORIG), FakeTarget(ORIG, reachable=False)
    rep = await cleaner({"crm": a, "farma": b}).clean(inv("crm", "farma"), owner="root", dry_run=False)
    assert rep.cleaned_targets == ("crm",) and [s[0] for s in rep.skipped_targets] == ["farma"]


# ---- local artefacts
async def test_local_deletion_wipes_files_dirs_symlinks_and_reports_totp(tmp_path):
    vault = tmp_path / "vault"
    vault.mkdir()
    (vault / "vault.json").write_text("{}")
    (vault / "a.enc").write_bytes(b"secret")
    key = tmp_path / "id_ed25519"
    key.write_text("PRIVATE")
    totp = tmp_path / "totp.secret"
    totp.write_text("SEED")
    target = tmp_path / "keep.txt"
    target.write_text("keep")
    link = tmp_path / "agent.sock"
    os.symlink(target, link)
    rep = await cleaner({}).clean(inv(paths=[vault, key, totp, link]), owner="root", dry_run=False)
    assert not any(p.exists() or p.is_symlink() for p in (vault, key, totp, link))
    assert rep.totp_reset is True and len(rep.removed_paths) == 4
    assert target.exists() and target.read_text() == "keep"  # symlink removed, target untouched


async def test_local_deletion_missing_path_is_noop_and_no_totp_flag(tmp_path):
    rep = await cleaner({}).clean(inv(paths=[tmp_path / "gone"]), owner="root", dry_run=False)
    assert rep.removed_paths == () and rep.totp_reset is False


async def test_local_deletion_is_confined_to_roots(tmp_path):
    inside, outside = tmp_path / "home", tmp_path / "other"
    inside.mkdir()
    outside.mkdir()
    ok, bad = inside / "x.enc", outside / "y.enc"
    ok.write_text("1")
    bad.write_text("2")
    c = cleaner({}, roots=[inside])
    rep = await c.clean(inv(paths=[ok]), owner="root", dry_run=False)
    assert rep.removed_paths == (ok,)
    with pytest.raises(MigrationError):
        await c.clean(inv(paths=[bad]), owner="root", dry_run=False)
    assert bad.exists()


async def test_owner_ssh_run_honours_the_owners_host_key_policy(tmp_path):
    """Regression: a forced StrictHostKeyChecking=yes beat the owner's `UserKnownHostsFile /dev/null` aliases -> every such target 'unreachable'."""
    from csb.adapters.legacy_cleaner import owner_ssh_run
    fake = tmp_path / "ssh"
    fake.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n')
    fake.chmod(0o755)
    rc, out, _e = await owner_ssh_run("root", ssh_bin=str(fake))("a", "true")
    assert rc == 0 and b"BatchMode=yes" in out and b"StrictHostKeyChecking" not in out
