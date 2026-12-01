"""Egress-IP vs `from=` allowlist check (doctor/status refuse to serve on mismatch)."""
from __future__ import annotations

import ipaddress
from collections.abc import Sequence


def egress_allowed(ip: str, cidrs: Sequence[str], allow_any_source: bool = False) -> bool:
    """True if ip is within any of cidrs. Empty cidrs only pass with explicit allow_any_source. Bad input => False."""
    if allow_any_source:
        return True
    try:
        addr = ipaddress.ip_address(ip)
        return any(addr in ipaddress.ip_network(c, strict=False) for c in cidrs)
    except ValueError:
        return False


def refreshed_cidrs(ip: str, old: Sequence[str], keep_previous: bool = False) -> tuple[str, ...]:
    """from= list after the egress IP changed: the host route for `ip` (+ the old CIDRs when keep_previous). Bad ip => ValueError."""
    a = ipaddress.ip_address(ip)
    new = f"{a}/{a.max_prefixlen}"
    return (new, *(c for c in old if c != new)) if keep_previous else (new,)
