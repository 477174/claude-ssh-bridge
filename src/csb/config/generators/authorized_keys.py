"""authorized_keys line: from=,restrict,command= (S11). from= required unless explicitly opted out."""
from __future__ import annotations

import ipaddress
import warnings
from collections.abc import Sequence

from csb.config.schema import GATE_PATH
from csb.errors import ConfigError


def _norm_cidrs(cidrs: Sequence[str]) -> list[str]:
    try:
        return [str(ipaddress.ip_network(c, strict=False)) for c in cidrs]
    except ValueError as e:
        raise ConfigError(f"invalid egress CIDR: {e}") from e


def render(pubkey: str, cidrs: Sequence[str], *, comment: str | None = None,
           allow_any_source: bool = False, gate_path: str = GATE_PATH) -> str:
    parts = pubkey.split()
    if len(parts) < 2 or parts[0] != "ssh-ed25519" or "\n" in pubkey or '"' in pubkey:
        raise ConfigError("public key must be a single-line ssh-ed25519 key")
    if comment is not None and any(c.isspace() or c == '"' for c in comment):
        raise ConfigError("unsafe key comment")
    if '"' in gate_path or any(c.isspace() for c in gate_path):
        raise ConfigError("unsafe gate path")
    opts: list[str] = []
    if cidrs:
        opts.append('from="%s"' % ",".join(_norm_cidrs(cidrs)))
    elif allow_any_source:
        warnings.warn("authorized_keys without from=: key usable from any source address",
                      UserWarning, stacklevel=2)
    else:
        raise ConfigError("egress_cidrs required for from= (or allow_any_source opt-out)")
    opts += ["restrict", f'command="{gate_path}"']
    tail = comment if comment is not None else (parts[2] if len(parts) > 2 else "")
    return " ".join([",".join(opts), parts[0], parts[1], *([tail] if tail else [])])
