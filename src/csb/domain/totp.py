"""RFC 6238 TOTP (HMAC-SHA1, 30 s, 6 digits) on RFC 4226 truncation. Pure stdlib."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
from datetime import datetime
from urllib.parse import quote

DIGITS = 6  # mirrors config.schema.TOTP_DIGITS (domain may not import config)
PERIOD_S = 30  # mirrors config.schema.TOTP_PERIOD_S
SECRET_BYTES = 20  # 160 bit


def hotp(secret: bytes, counter: int, digits: int = DIGITS) -> str:
    mac = hmac.new(secret, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    n = struct.unpack(">I", mac[off : off + 4])[0] & 0x7FFFFFFF
    return str(n % 10**digits).zfill(digits)


def step_at(at: datetime) -> int:
    return int(at.timestamp()) // PERIOD_S


def match_step(secret: bytes, code: str, at: datetime, window: int) -> int | None:
    """Matched step or None. Constant-time over every candidate (no early exit). Non-6-ASCII-digit input => None."""
    if len(code) != DIGITS or not code.isascii() or not code.isdigit():
        return None
    now = step_at(at)
    found: int | None = None
    for s in range(now - window, now + window + 1):
        if s >= 0 and hmac.compare_digest(hotp(secret, s).encode(), code.encode()):
            found = s
    return found


def new_secret() -> bytes:
    return secrets.token_bytes(SECRET_BYTES)


def b32(secret: bytes) -> str:
    return base64.b32encode(secret).decode().rstrip("=")


def from_b32(s: str) -> bytes:
    s = s.strip().replace(" ", "").upper()
    return base64.b32decode(s + "=" * (-len(s) % 8))


def otpauth_uri(secret_b32: str, label: str, account: str) -> str:
    issuer = quote(label, safe="")
    return (
        f"otpauth://totp/{issuer}:{quote(account, safe='')}?secret={secret_b32}&issuer={issuer}"
        f"&algorithm=SHA1&digits={DIGITS}&period={PERIOD_S}"
    )
