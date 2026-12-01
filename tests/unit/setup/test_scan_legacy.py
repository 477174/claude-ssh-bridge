"""scan_legacy (read-only) + SystemLegacyFiles on a real tmp tree shaped like the real machine (service user csb, root-owned old config,
partial vault from a failed first `csb on`, plaintext key/totp/tunnel credential)."""
from __future__ import annotations

import tomllib
from pathlib import Path

from csb.adapters.legacy_cleaner import (
    SystemLegacyCleaner,
    SystemLegacyFiles,
    find_old_config,
    scan_legacy,
)
from csb.application.migrate_legacy import v1_to_v2
from csb.config.schema import Config
from tests.fakes.ports import FakeClock
from tests.unit.setup.test_migrate import V1


def machine(tmp_path: Path, *, v1: bool = True):
    home = tmp_path / "home" / "csb"
    state, conf = home / ".local/state/csb", home / ".config/csb"
    for d in (state / "ssh", state / "vault", state / "tickets", state / "run", conf):
        d.mkdir(parents=True)
    text = V1.replace("/home/csb", str(home))
    (conf / "config.toml").write_text(text if v1 else "schema_version = 2\n")
    (state / "vault" / "vault.json").write_text("{}")
    (state / "vault" / "tmp.enc.partial").write_text("partial")  # a failed first `csb on`
    (state / "ssh" / "id_ed25519").write_text("PRIVATE")
    (state / "ssh" / "id_ed25519.pub").write_text("pub")
    (state / "tickets" / "crm.key").write_text("k")
    (state / "totp.secret").write_text("SEED")
    (state / "csb-totp.png").write_bytes(b"png")
    (conf / "tunnel-credentials.json").write_text('{"TunnelID": "x"}')
    return home, state, conf


def test_scan_finds_every_legacy_artefact_and_targets(tmp_path):
    home, _state, _conf = machine(tmp_path)
    inv = scan_legacy(tmp_path / "etc" / "config.toml", pointer=None, service_home=home)
    assert inv.old_config is True and inv.targets == ("crm_server_connect", "farmaeasy_server_connection")
    names = {str(p.relative_to(home)) for p in inv.local_paths}
    assert {".local/state/csb/vault", ".local/state/csb/tickets", ".local/state/csb/ssh/id_ed25519", ".local/state/csb/ssh/id_ed25519.pub",
            ".local/state/csb/totp.secret", ".local/state/csb/csb-totp.png", ".config/csb/tunnel-credentials.json"} <= names


def test_scan_never_flags_the_new_models_own_files(tmp_path):
    home, state, conf = machine(tmp_path, v1=False)
    for p in list((state / "vault").iterdir()):
        p.unlink()
    (state / "vault").rmdir()
    for p in list((state / "tickets").iterdir()) + [state / "ssh" / "id_ed25519", state / "ssh" / "id_ed25519.pub", conf / "tunnel-credentials.json"]:
        p.unlink()
    (state / "tickets").rmdir()
    # what the NEW model keeps in the same state dir: must never be read as legacy
    (state / "tunnel-credentials.json").write_text("{}")
    inv = scan_legacy(tmp_path / "etc" / "config.toml", pointer=None, service_home=home)
    assert inv == scan_legacy(tmp_path / "x", pointer=None, service_home=home) and inv.local_paths == () and not inv.old_config and inv.targets == ()


def test_scan_clean_host_is_empty(tmp_path):
    assert scan_legacy(tmp_path / "none.toml", pointer=None, service_home=None) == scan_legacy(tmp_path / "none.toml")
    inv = scan_legacy(tmp_path / "none.toml", pointer=None, service_home=tmp_path / "nohome")
    assert inv.targets == () and inv.local_paths == () and inv.old_config is False


def test_scan_follows_the_pointer_to_the_old_config(tmp_path):
    _home, _s, conf = machine(tmp_path)
    ptr = tmp_path / "config-path"
    ptr.write_text(str(conf / "config.toml"))
    old = find_old_config(tmp_path / "etc" / "config.toml", pointer=ptr, service_home=None)
    assert old is not None and old.path == conf / "config.toml"


def test_new_tunnel_credential_destination_is_excluded_from_deletion(tmp_path):
    home, state, conf = machine(tmp_path)
    (state / "tunnel-credentials.json").write_text('{"TunnelID": "x"}')  # the NEW location (already copied)
    inv = scan_legacy(tmp_path / "e" / "c.toml", service_home=home)
    assert state / "tunnel-credentials.json" not in inv.local_paths and conf / "tunnel-credentials.json" in inv.local_paths


async def test_full_real_tree_migration_then_scan_is_empty_and_no_new_files_touched(tmp_path):
    """Whole flow on disk: clean (no targets) -> files -> convert config; afterwards the scan finds nothing (idempotent)."""
    home, state, conf = machine(tmp_path)
    cfgp = tmp_path / "etc" / "config.toml"
    files = SystemLegacyFiles(pointer=None, service_home=lambda: home)
    inv = scan_legacy(cfgp, service_home=home)
    inv = type(inv)((), inv.local_paths, inv.old_config)  # no remote targets in this test
    old = files.old_config(cfgp)
    cred = files.old_credentials(inv)
    assert cred == conf / "tunnel-credentials.json"
    new_cred = state / "tunnel-credentials.json"
    new_cred.write_text(cred.read_text())  # what HostProvisioner.copy_tunnel_credentials does
    rep = await SystemLegacyCleaner(lambda _o: None, FakeClock(), roots=[home]).clean(inv, owner="root", dry_run=False)  # type: ignore[arg-type,return-value]
    assert rep.totp_reset is True and new_cred.exists() and not (state / "totp.secret").exists() and not (state / "vault").exists()
    files.backup_config(old)
    text = v1_to_v2(old.text, owner="root")
    import os
    import pwd

    import pytest
    if os.geteuid() == 0:
        files.install_config(cfgp, text, pwd.getpwuid(0).pw_name)
        assert Config.model_validate(tomllib.loads(cfgp.read_text())).schema_version == 2
        assert oct(cfgp.stat().st_mode & 0o777) == "0o640"
    else:
        pytest.skip("chown needs root")
    files.retire_config(old, cfgp)
    assert (conf / "config.toml.v1.bak").read_text() == old.text and not (conf / "config.toml").exists()
    after = scan_legacy(cfgp, service_home=home)
    assert after.targets == () and after.local_paths == () and after.old_config is False
