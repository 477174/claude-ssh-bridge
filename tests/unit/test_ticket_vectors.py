"""H1 bridge side: TicketMinter output equals the shared wire vectors (tests/fixtures/gate_wire_v2.json)."""
from __future__ import annotations

import json
import re
import secrets
from pathlib import Path

import pytest

from csb.adapters.ticket_minter import VaultTicketMinter, hostkey_fingerprint, mac_input
from csb.config.schema import AliasCfg, TicketCfg
from csb.errors import BridgeLockedError, CsbError, TicketError
from csb.ports import TicketMinter
from tests.fakes.ports import FakeClock
from tests.fakes.samples import HOST_FP

VEC = json.loads((Path(__file__).parents[1] / "fixtures" / "gate_wire_v2.json").read_text())
ENV, MINT = VEC["gate_env"], VEC["mint_vector"]


class MemVault:
    """Minimal SecretVault stand-in (K's tests/fakes/secret_vault.py is equivalent)."""

    def __init__(self, unlocked: bool = True) -> None:
        self.unlocked, self.data, self.locked_with = unlocked, {}, []

    def get(self, name: str) -> bytes:
        if not self.unlocked:
            raise BridgeLockedError("locked")
        if name not in self.data:
            raise CsbError("absent")
        return self.data[name]

    def put(self, name: str, secret: bytes) -> None:
        if not self.unlocked:
            raise BridgeLockedError("locked")
        self.data[name] = secret

    def lock(self, reason: str) -> None:
        self.unlocked = False
        self.locked_with.append(reason)
        self.data.clear()


def minter(vault: MemVault, iat: int = MINT["iat"]):
    from datetime import UTC, datetime
    clock = FakeClock(datetime.fromtimestamp(iat, UTC))
    alias = AliasCfg(host="h", user="u", host_key_fingerprint=HOST_FP, host_key="h " + ENV["hostkey_pub_line"])
    return VaultTicketMinter(vault, {MINT["alias"]: alias}, TicketCfg(ttl_s=60), clock, nonce=lambda: MINT["nonce"])


def test_hostkey_fp_vector():
    assert hostkey_fingerprint(ENV["hostkey_pub_line"]) == ENV["hostkey_fp"]


def test_mac_input_vector():
    got = mac_input(MINT["alias"], ENV["hostkey_fp"], tuple(MINT["argv"]), MINT["request_hash"], MINT["nonce"], MINT["iat"], MINT["exp"])
    assert got == MINT["mac_input"]


def test_h1_mint_matches_vector():
    v = MemVault()
    v.put(f"ticket/{MINT['alias']}", ENV["ticket_key"].encode())
    m = minter(v)
    assert isinstance(m, TicketMinter)
    t = m.mint(MINT["alias"], tuple(MINT["argv"]), MINT["request_hash"])
    assert t == MINT["ticket"]
    assert re.fullmatch(r"[0-9a-f-]+", t)


def test_h1_mint_fails_closed_no_key():
    with pytest.raises(TicketError):
        minter(MemVault()).mint(MINT["alias"], ("ls",), "0" * 64)


@pytest.mark.parametrize("bad", [b"zz", b"00" * 31, b"\xff" * 64])
def test_h1_mint_fails_closed_malformed_key(bad):
    v = MemVault()
    v.put(f"ticket/{MINT['alias']}", bad)
    with pytest.raises(TicketError):
        minter(v).mint(MINT["alias"], ("ls",), "0" * 64)


def test_h1_mint_rejects_empty_args_and_unknown_alias():
    v = MemVault()
    v.put(f"ticket/{MINT['alias']}", ENV["ticket_key"].encode())
    m = minter(v)
    for argv in ((), ("",), ("a\0b",)):
        with pytest.raises(TicketError):
            m.mint(MINT["alias"], argv, "0" * 64)
    with pytest.raises(TicketError):
        m.mint("nope", ("ls",), "0" * 64)


def test_h14_mint_locked_raises():
    with pytest.raises(BridgeLockedError):
        minter(MemVault(unlocked=False)).mint(MINT["alias"], ("ls",), "0" * 64)


def test_h1_nonce_fresh_by_default():
    v = MemVault()
    v.put(f"ticket/{MINT['alias']}", ENV["ticket_key"].encode())
    m = minter(v)
    m._nonce = lambda: secrets.token_hex(16)  # the production default
    a, b = (m.mint(MINT["alias"], ("ls",), "0" * 64).split("-")[2] for _ in range(2))
    assert a != b and len(a) == 32


def test_h1_rotate_stores_new_hex_key_in_vault():
    v = MemVault()
    m = minter(v)
    k = m.rotate(MINT["alias"])
    assert re.fullmatch(r"[0-9a-f]{64}", k) and v.data[f"ticket/{MINT['alias']}"] == k.encode()
    assert m.rotate(MINT["alias"]) != k


def test_h1_destroy_locks_vault_fail_closed():
    v = MemVault()
    v.put(f"ticket/{MINT['alias']}", ENV["ticket_key"].encode())
    m = minter(v)
    m.destroy()
    assert v.locked_with == ["panic"]
    with pytest.raises(BridgeLockedError):
        m.mint(MINT["alias"], ("ls",), "0" * 64)
