"""Request hash binding an approval to the exact (alias, argv, request_id)."""
from __future__ import annotations

import hashlib
import hmac
import struct
from collections.abc import Sequence

_PREFIX = b"csb1"


def request_hash(alias: str, argv: Sequence[str], request_id: str) -> str:
    """sha256(b"csb1" || per field u32be(len) || utf-8 bytes) over alias, each argv item, request_id."""
    h = hashlib.sha256(_PREFIX)
    for field in (alias, *argv, request_id):
        b = field.encode("utf-8", "surrogatepass")
        h.update(struct.pack(">I", len(b)))
        h.update(b)
    return h.hexdigest()


def hashes_equal(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())
