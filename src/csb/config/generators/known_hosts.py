"""known_hosts rendering + fingerprint helpers (pinned keys come from `alias add`)."""
from __future__ import annotations

import base64
import hashlib
from collections.abc import Mapping

from csb.config.generators import header
from csb.errors import ConfigError


def fingerprint(key_b64: str) -> str:
    raw = base64.b64decode(key_b64, validate=True)
    return "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")


def host_pattern(host: str, port: int) -> str:
    return host if port == 22 else f"[{host}]:{port}"


def entry(host: str, port: int, key_type: str, key_b64: str, expected_fp: str) -> str:
    """One known_hosts line; refuses if key does not match the pinned fingerprint."""
    if fingerprint(key_b64) != expected_fp:
        raise ConfigError("host key does not match pinned fingerprint", host=host)
    if not key_type.startswith(("ssh-", "ecdsa-")) or any(c.isspace() for c in key_type + key_b64):
        raise ConfigError("malformed host key")
    return f"{host_pattern(host, port)} {key_type} {key_b64}"


def render(entries: Mapping[str, str], cfg_hash: str) -> str:
    return "\n".join([header(cfg_hash), *(entries[k] for k in sorted(entries))]) + "\n"
