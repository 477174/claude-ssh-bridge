import hashlib
import json
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Any

from csb.domain.audit_chain import GENESIS, compute_hash, verify_chain

T = datetime(2025, 1, 1, tzinfo=timezone.utc)


@dataclass(frozen=True)
class R:
    seq: int
    ts: datetime
    event_type: str
    payload: dict[str, Any]
    prev_hash: str
    hash: str


def build(n: int) -> list[R]:
    out, prev = [], GENESIS
    for i in range(1, n + 1):
        p = {"b": i, "a": "x"}
        h = compute_hash(prev, i, T, "ev", p)
        out.append(R(i, T, "ev", p, prev, h))
        prev = h
    return out


def test_genesis():
    assert GENESIS == "0" * 64


def test_hash_vector():
    canon = json.dumps({"seq": 1, "ts": T.isoformat(), "type": "ev", "payload": {"a": "x", "b": 1}},
                       sort_keys=True, separators=(",", ":")).encode()
    assert compute_hash(GENESIS, 1, T, "ev", {"b": 1, "a": "x"}) == hashlib.sha256(GENESIS.encode() + canon).hexdigest()


def test_key_order_irrelevant_unicode_kept():
    assert compute_hash(GENESIS, 1, T, "e", {"a": 1, "b": "é"}) == compute_hash(GENESIS, 1, T, "e", {"b": "é", "a": 1})


def test_valid_and_empty():
    r = verify_chain(build(5))
    assert r.ok and r.records == 5 and r.first_bad_seq is None
    assert verify_chain([]).ok


def test_payload_tamper():
    rs = build(5)
    rs[2] = replace(rs[2], payload={"a": "evil", "b": 3})
    r = verify_chain(rs)
    assert not r.ok and r.first_bad_seq == 3


def test_deleted_record():
    rs = build(5)
    del rs[1]
    assert verify_chain(rs).first_bad_seq == 3


def test_reordered():
    rs = build(4)
    rs[1], rs[2] = rs[2], rs[1]
    assert not verify_chain(rs).ok


def test_rewritten_first_prev():
    rs = build(2)
    rs[0] = replace(rs[0], prev_hash="1" * 64)
    assert verify_chain(rs).first_bad_seq == 1


def test_anchor_for_rotated_segment():
    rs = build(5)[2:]
    assert not verify_chain(rs).ok
    assert verify_chain(rs, anchor=rs[0].prev_hash).ok
