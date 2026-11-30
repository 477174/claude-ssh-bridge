"""Hash-chained audit model. hash = sha256(prev_hash || canonical_json({seq,ts,type,payload}))."""
from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Protocol

GENESIS = "0" * 64


class RecordLike(Protocol):  # structurally satisfied by csb.ports.AuditRecord
    @property
    def seq(self) -> int: ...
    @property
    def ts(self) -> datetime: ...
    @property
    def event_type(self) -> str: ...
    @property
    def payload(self) -> Mapping[str, Any]: ...
    @property
    def prev_hash(self) -> str: ...
    @property
    def hash(self) -> str: ...


@dataclass(frozen=True, slots=True)
class ChainReport:  # same fields as csb.ports.AuditVerifyReport
    ok: bool
    records: int
    first_bad_seq: int | None


def canonical_json(seq: int, ts: datetime | str, event_type: str, payload: Mapping[str, Any]) -> bytes:
    t = ts.isoformat() if isinstance(ts, datetime) else ts
    obj = {"seq": seq, "ts": t, "type": event_type, "payload": payload}
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def compute_hash(prev_hash: str, seq: int, ts: datetime | str, event_type: str, payload: Mapping[str, Any]) -> str:
    return hashlib.sha256(prev_hash.encode("ascii") + canonical_json(seq, ts, event_type, payload)).hexdigest()


def verify_chain(records: Sequence[RecordLike], anchor: str = GENESIS) -> ChainReport:
    """Check linkage, contiguous seq and hashes. `anchor` = expected prev_hash of first record (rotation)."""
    prev = anchor
    expected_seq: int | None = None
    for r in records:
        bad = (
            r.prev_hash != prev
            or (expected_seq is not None and r.seq != expected_seq)
            or r.hash != compute_hash(r.prev_hash, r.seq, r.ts, r.event_type, r.payload)
        )
        if bad:
            return ChainReport(False, len(records), r.seq)
        prev = r.hash
        expected_seq = r.seq + 1
    return ChainReport(True, len(records), None)
