"""H1/H14 TicketMinter: HMAC-SHA256 one-time gate tickets; per-alias key read from the SecretVault. Wire: docs/CONTRACT-AMENDMENT-7.md §1."""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from collections.abc import Callable, Mapping

from csb.config.schema import AliasCfg, TicketCfg
from csb.errors import BridgeLockedError, CsbError, TicketError
from csb.ports import Clock, SecretVault

_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def hostkey_fingerprint(host_key: str) -> str:
    """sha256 hex of the ASCII "<type> <base64>" (a leading host field, if present, is dropped)."""
    parts = host_key.split()
    if len(parts) < 2:
        raise TicketError("alias host key malformed")
    return hashlib.sha256(f"{parts[-2]} {parts[-1]}".encode("ascii")).hexdigest()


def mac_input(alias: str, hostkey_fp: str, argv: tuple[str, ...], reqhash: str, nonce: str, iat: int, exp: int) -> str:
    argvhex = " ".join(a.encode().hex() for a in argv)
    return "\n".join(("csb-ticket", "v2", alias, hostkey_fp, argvhex, reqhash, nonce, str(iat), str(exp)))


class VaultTicketMinter:
    def __init__(self, vault: SecretVault, aliases: Mapping[str, AliasCfg], cfg: TicketCfg, clock: Clock,
                 nonce: Callable[[], str] = lambda: secrets.token_hex(16)) -> None:
        self._vault, self._aliases, self._cfg, self._clock, self._nonce = vault, aliases, cfg, clock, nonce

    def _key(self, alias: str) -> bytes:
        try:
            raw = bytes(self._vault.get(f"ticket/{alias}"))
        except BridgeLockedError:
            raise
        except CsbError as e:
            raise TicketError(f"no ticket key for alias {alias}") from e  # fail closed
        try:
            text = raw.decode("ascii").strip()
        except UnicodeDecodeError:
            raise TicketError("ticket key malformed") from None
        if not _HEX64.fullmatch(text):
            raise TicketError("ticket key malformed")
        return bytes.fromhex(text)

    def mint(self, alias: str, argv: tuple[str, ...], request_hash: str) -> str:
        acfg = self._aliases.get(alias)
        if acfg is None:
            raise TicketError(f"unknown alias {alias}")
        if not argv or any(a == "" or "\0" in a for a in argv):
            raise TicketError("argv items must be non-empty and NUL-free")
        key = self._key(alias)
        iat = int(self._clock.now().timestamp())
        exp = iat + self._cfg.ttl_s
        nonce = self._nonce()
        msg = mac_input(alias, hostkey_fingerprint(acfg.host_key), argv, request_hash, nonce, iat, exp)
        mac = hmac.new(key, msg.encode(), hashlib.sha256).hexdigest()
        return f"{iat}-{exp}-{nonce}-{request_hash}-{mac}"

    def rotate(self, alias: str, key: str | None = None) -> str:
        if alias not in self._aliases:
            raise TicketError(f"unknown alias {alias}")
        if key is None:
            key = secrets.token_hex(32)
        elif not _HEX64.fullmatch(key):
            raise TicketError("ticket key malformed")
        self._vault.put(f"ticket/{alias}", key.encode("ascii"))  # BridgeLockedError propagates
        return key

    def destroy(self, alias: str | None = None) -> None:
        """Panic: lock the vault (drops every in-memory key => nothing can be minted) — the ciphertext stays for recovery by rotate."""
        self._vault.lock("panic")
