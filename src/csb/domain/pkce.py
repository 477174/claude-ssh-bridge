"""PKCE (RFC 7636), S256 only."""
from __future__ import annotations

import base64
import hashlib
import hmac
import re

_VERIFIER = re.compile(r"[A-Za-z0-9\-._~]{43,128}")
_CHALLENGE = re.compile(r"[A-Za-z0-9\-_]{43}")  # base64url(sha256) without padding


def s256(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode().rstrip("=")


def valid_verifier(s: str) -> bool:
    return _VERIFIER.fullmatch(s) is not None


def valid_challenge(s: str) -> bool:
    return _CHALLENGE.fullmatch(s) is not None


def verify(verifier: str, challenge: str) -> bool:
    return valid_verifier(verifier) and valid_challenge(challenge) and hmac.compare_digest(s256(verifier).encode(), challenge.encode())
