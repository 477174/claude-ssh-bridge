"""Frozen contract files must match recorded hashes. Change => docs/contract-requests/<WP>.md + re-record by the orchestrator."""
import json
from pathlib import Path

from tests.architecture import _scan as s

REC = Path(__file__).with_name("frozen_hashes.json")


def mismatches(root: Path, rec: dict[str, str]) -> list[str]:
    return [p for p, h in rec.items() if not (root / p).exists() or s.sha(root / p) != h]


def test_frozen_contracts_unchanged(): assert mismatches(s.ROOT, json.loads(REC.read_text())) == []
def test_record_covers_all_frozen(): assert set(json.loads(REC.read_text())) == set(s.FROZEN)


def test_control_modified_file_caught(tmp_path):
    f = tmp_path / "ports.py"; f.write_text("a")
    rec = {"ports.py": s.sha(f)}
    assert mismatches(tmp_path, rec) == []
    f.write_text("b"); assert mismatches(tmp_path, rec) == ["ports.py"]
    f.unlink(); assert mismatches(tmp_path, rec) == ["ports.py"]
