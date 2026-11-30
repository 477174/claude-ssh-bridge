"""Human-typable CLI consent codes (`K7QM-2XPD`). No ambiguous glyphs (0/O, 1/I/L)."""
from __future__ import annotations

import secrets

ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
LENGTH = 8


def new_code() -> str:
    c = "".join(secrets.choice(ALPHABET) for _ in range(LENGTH))
    return f"{c[:4]}-{c[4:]}"


def normalize(s: str) -> str:
    """Canonical form (upper-case, no dashes/whitespace) used for hashing and lookup."""
    return "".join(ch for ch in s.upper() if ch not in "- \t\r\n")
