import hashlib
import struct

from csb.domain.hashing import request_hash


def _ref(*fields: str) -> str:
    h = hashlib.sha256(b"csb1")
    for f in fields:
        b = f.encode()
        h.update(struct.pack(">I", len(b)) + b)
    return h.hexdigest()


def test_vector_matches_independent_construction():
    assert request_hash("prod-db", ["ls", "-l"], "r1") == _ref("prod-db", "ls", "-l", "r1")


def test_fixed_vector_shape():
    h = request_hash("prod-db", ["uptime"], "req-1")
    assert len(h) == 64 and int(h, 16) >= 0


def test_boundary_ambiguity_resisted():
    assert request_hash("a", ["bc"], "r") != request_hash("ab", ["c"], "r")
    assert request_hash("a", ["b", "c"], "r") != request_hash("a", ["bc"], "r")


def test_binds_each_field():
    base = request_hash("prod-db", ["ls"], "r1")
    assert base != request_hash("web-1", ["ls"], "r1")
    assert base != request_hash("prod-db", ["ls", "-a"], "r1")
    assert base != request_hash("prod-db", ["ls"], "r2")
    assert base == request_hash("prod-db", ("ls",), "r1")
