"""JSONL append-only audit sink with sha256 hash chain, redaction, fsync, 0600 perms."""
from __future__ import annotations

import asyncio
import fcntl
import json
import os
import re
import subprocess
import sys
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from csb.domain.audit_chain import GENESIS, compute_hash, verify_chain
from csb.domain.classification import redact
from csb.ports import AuditRecord, AuditVerifyReport

_ROT = re.compile(r"\.(\d{6})$")


def _flag(path: Path, on: bool) -> None:
    """Best-effort append-only attribute (Linux chattr +a / macOS chflags sappnd)."""
    cmd = (
        ["chflags", "sappnd" if on else "nosappnd", str(path)]
        if sys.platform == "darwin"
        else ["chattr", "+a" if on else "-a", str(path)]
    )
    try:
        subprocess.run(cmd, capture_output=True, timeout=5, check=False)
    except (OSError, subprocess.SubprocessError):
        pass


def _to_line(r: AuditRecord) -> str:
    return json.dumps(
        {"seq": r.seq, "ts": r.ts.isoformat(), "event_type": r.event_type,
         "payload": r.payload, "prev_hash": r.prev_hash, "hash": r.hash},
        sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    )


def _from_line(line: str) -> AuditRecord:
    d = json.loads(line)
    return AuditRecord(
        seq=int(d["seq"]), ts=datetime.fromisoformat(d["ts"]), event_type=str(d["event_type"]),
        payload=d["payload"], prev_hash=str(d["prev_hash"]), hash=str(d["hash"]),
    )


class FileAuditSink:
    def __init__(
        self, path: Path, *, redact_patterns: Sequence[str] = (), max_arg_chars: int = 2000,
        fsync: bool = True, rotate_mb: int = 50, append_only_flag: bool = False,
    ) -> None:
        self._path = Path(path).expanduser()
        self._patterns = tuple(redact_patterns)
        self._max = max_arg_chars
        self._fsync = fsync
        self._rotate_bytes = rotate_mb * 1024 * 1024
        self._flag = append_only_flag
        self._lock = asyncio.Lock()
        self._head: tuple[int, str] | None = None  # informational only

    # ---- files ----
    def _files(self) -> list[Path]:
        rot = sorted(
            p for p in self._path.parent.glob(self._path.name + ".*") if _ROT.search(p.name)
        )
        return [*rot, *([self._path] if self._path.exists() else [])]

    def _lines(self) -> list[str]:
        out: list[str] = []
        for p in self._files():
            out.extend(ln for ln in p.read_text(encoding="utf-8").split("\n") if ln.strip())
        return out

    @staticmethod
    def _last_line(p: Path) -> str | None:
        with p.open("rb") as f:
            size = f.seek(0, os.SEEK_END)
            n = 65536
            while True:
                f.seek(max(0, size - n))
                lines = [x for x in f.read().split(b"\n") if x.strip()]
                if size <= n or len(lines) > 1:
                    return lines[-1].decode("utf-8") if lines else None
                n *= 8

    def _load_head(self) -> tuple[int, str]:
        for p in reversed(self._files()):
            ln = self._last_line(p)
            if ln:
                r = _from_line(ln)
                return r.seq, r.hash
        return 0, GENESIS

    def archived(self) -> list[tuple[str, int | None]]:
        """Archived segments `<name>.forked-*` (never part of the live chain): (file, first bad seq)."""
        out: list[tuple[str, int | None]] = []
        for p in sorted(self._path.parent.glob(self._path.name + ".forked-*")):
            try:
                recs = [_from_line(x) for x in p.read_text(encoding="utf-8").split("\n") if x.strip()]
                out.append((p.name, verify_chain(recs).first_bad_seq))
            except (ValueError, KeyError, TypeError, OSError):
                out.append((p.name, None))
        return out

    def _clean(self, v: Any) -> Any:
        if isinstance(v, str):
            return redact(v, self._patterns, self._max)
        if isinstance(v, Mapping):
            return {str(k): self._clean(x) for k, x in v.items()}
        if isinstance(v, (list, tuple)):
            return [self._clean(x) for x in v]
        if v is None or isinstance(v, (bool, int, float)):
            return v
        return redact(str(v), self._patterns, self._max)

    def _rotate_if_needed(self) -> None:
        try:
            size = self._path.stat().st_size
        except FileNotFoundError:
            return
        if size < self._rotate_bytes:
            return
        nums = [int(m.group(1)) for p in self._files() if (m := _ROT.search(p.name))]
        dest = self._path.with_name(f"{self._path.name}.{(max(nums, default=0) + 1):06d}")
        if self._flag:
            _flag(self._path, False)
        os.rename(self._path, dest)
        if self._flag:
            _flag(dest, True)

    def _write(self, line: str) -> None:
        new = not self._path.exists()
        fd = os.open(self._path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, (line + "\n").encode("utf-8"))
            if self._fsync:
                os.fsync(fd)
        finally:
            os.close(fd)
        if new and self._flag:
            _flag(self._path, True)

    # ---- port ----
    def _append_locked(self, event_type: str, payload: Mapping[str, Any]) -> AuditRecord:
        """Exclusive flock across processes; head re-read from disk every time (never cached)."""
        self._path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        lfd = os.open(self._path.with_name(self._path.name + ".lock"), os.O_WRONLY | os.O_CREAT, 0o600)
        try:
            os.fchmod(lfd, 0o600)
            fcntl.flock(lfd, fcntl.LOCK_EX)
            clean = self._clean(json.loads(json.dumps(payload, default=str)))
            self._rotate_if_needed()
            last, prev = self._load_head()
            seq, ts = last + 1, datetime.now(UTC)
            rec = AuditRecord(
                seq=seq, ts=ts, event_type=event_type, payload=clean, prev_hash=prev,
                hash=compute_hash(prev, seq, ts, event_type, clean),
            )
            self._write(_to_line(rec))
            self._head = (seq, rec.hash)
            return rec
        finally:
            os.close(lfd)  # releases the flock

    async def append(self, event_type: str, payload: Mapping[str, Any]) -> AuditRecord:
        async with self._lock:
            return self._append_locked(event_type, payload)

    def _records(self) -> list[AuditRecord]:
        return [_from_line(ln) for ln in self._lines()]

    async def verify(self) -> AuditVerifyReport:
        lines = self._lines()
        recs: list[AuditRecord] = []
        for ln in lines:
            try:
                recs.append(_from_line(ln))
            except (ValueError, KeyError, TypeError):
                return AuditVerifyReport(ok=False, records=len(recs), first_bad_seq=len(recs) + 1)
        rep = verify_chain(recs)
        return AuditVerifyReport(ok=rep.ok, records=rep.records, first_bad_seq=rep.first_bad_seq)

    def tail(self, n: int) -> Sequence[AuditRecord]:
        return self._records()[-n:] if n > 0 else []

    @property
    def head_hash(self) -> str:
        return self._load_head()[1]
