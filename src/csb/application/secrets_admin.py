"""Vault creation use case (H14, Amendment 11): the ONE place that creates a vault and moves plaintext secrets into it.
Used by `csb on` (first run), `csb secrets encrypt` and the setup wizard (via composition). The caller owns the passphrase prompt."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from csb.ports import SecretVault


@dataclass(frozen=True, slots=True)
class MigrateResult:
    migrated: tuple[str, ...]
    totp_discarded: bool  # a legacy plaintext TOTP secret existed: never carried into the vault, a NEW one must be enrolled


def migrate(vault: SecretVault, plaintext_paths: Mapping[str, str]) -> MigrateResult:
    """The `secrets encrypt` core on an open vault: plaintext ssh key + tunnel credential + ticket keys -> vault; legacy plaintext TOTP discarded."""
    paths = dict(plaintext_paths)
    totp_old = "totp" in paths and Path(paths["totp"]).exists()
    return MigrateResult(tuple(vault.migrate_plaintext(paths, discard=("totp",))), totp_old)


def create_vault(vault: SecretVault, plaintext_paths: Mapping[str, str], passphrase: str) -> MigrateResult:
    """First-run sequence: init (WeakPassphraseError on a weak one) -> migrate -> lock. The caller unlocks afterwards (composition.unlock_cli)."""
    vault.init(passphrase)
    res = migrate(vault, plaintext_paths)
    vault.lock("cli")
    return res
