"""secrets_admin: the one vault-creation use case (init -> migrate -> lock; legacy plaintext TOTP reported)."""
from __future__ import annotations

from csb.application import secrets_admin


class _Vault:
    def __init__(self) -> None:
        self.calls: list[tuple] = []

    def init(self, pw: str) -> None:
        self.calls.append(("init", pw))

    def migrate_plaintext(self, paths, discard=()):  # noqa: ANN001
        self.calls.append(("migrate", tuple(sorted(paths)), tuple(discard)))
        return [n for n in paths if n not in discard]

    def lock(self, reason: str) -> None:
        self.calls.append(("lock", reason))


def test_create_vault_sequence_and_totp_flag(tmp_path):
    totp = tmp_path / "totp"
    totp.write_text("x")
    v = _Vault()
    res = secrets_admin.create_vault(v, {"ssh_key": str(tmp_path / "k"), "totp": str(totp)}, "pw")  # type: ignore[arg-type]
    assert [c[0] for c in v.calls] == ["init", "migrate", "lock"] and v.calls[-1] == ("lock", "cli")
    assert res.migrated == ("ssh_key",) and res.totp_discarded is True


def test_migrate_without_plaintext_totp(tmp_path):
    assert secrets_admin.migrate(_Vault(), {"totp": str(tmp_path / "none")}).totp_discarded is False  # type: ignore[arg-type]
