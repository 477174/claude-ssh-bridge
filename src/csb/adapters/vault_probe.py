"""Doctor extra (H14): vault_plaintext_secret / vault_perms / vault_kdf_weak. Returns (name, status, detail)."""
from __future__ import annotations

from collections.abc import Awaitable, Callable, Sequence

from csb.adapters.secret_vault import FileSecretVault

DoctorCheck = tuple[str, str, str]


def build_vault_probe(vault: FileSecretVault, configured_log2_n: int) -> Callable[[], Awaitable[Sequence[DoctorCheck]]]:
    async def probe() -> Sequence[DoctorCheck]:
        out: list[DoctorCheck] = []
        left = vault.plaintext_leftovers()
        out.append(("vault_plaintext_secret", "fail", "plaintext secrets present: " + ", ".join(left) + " (run `csb secrets encrypt`)")
                   if left else ("vault_plaintext_secret", "ok", "no plaintext secrets"))
        if "totp" in left:
            out.append(("totp_predates_vault", "warn", ("TOTP enrolment is a legacy plaintext file (exposed): after `csb secrets encrypt` "
                        "it is discarded; run `csb auth totp enroll` for a new one")))
        perms = vault.perm_problems()
        out.append(("vault_perms", "fail", "; ".join(perms)) if perms else ("vault_perms", "ok", "0700/0600"))
        n = vault.kdf_log2_n()
        if n is None:
            out.append(("vault_kdf_weak", "warn", "no vault (run `csb secrets encrypt`)"))
        elif n < configured_log2_n:
            out.append(("vault_kdf_weak", "warn", f"scrypt log2_n={n} < configured {configured_log2_n}; re-wrapped at next unlock"))
        else:
            out.append(("vault_kdf_weak", "ok", f"scrypt log2_n={n}"))
        return out
    return probe
