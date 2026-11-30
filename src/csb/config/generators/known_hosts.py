"""known_hosts rendering + fingerprint helpers (pinned keys come from `alias add`)."""
from __future__ import annotations

import base64
import hashlib
from collections.abc import Mapping

from csb.config.generators import header
from csb.config.schema import AliasCfg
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


def from_alias(a: AliasCfg) -> str:
    """known_hosts line for an alias from its pinned `host_key` ("<type> <base64>"); verified against host_key_fingerprint."""
    parts = a.host_key.split()
    if len(parts) != 2:
        raise ConfigError("host_key must be '<type> <base64>'", host=a.host)
    try:
        return entry(a.host, a.port, parts[0], parts[1], a.host_key_fingerprint)
    except ValueError as e:  # bad base64
        raise ConfigError("host_key is not valid base64", host=a.host) from e


def render(entries: Mapping[str, str], cfg_hash: str) -> str:
    return "\n".join([header(cfg_hash), *(entries[k] for k in sorted(entries))]) + "\n"
