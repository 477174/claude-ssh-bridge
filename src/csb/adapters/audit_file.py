"""JSONL append-only audit sink with sha256 hash chain, redaction, fsync, 0600 perms."""
from __future__ import annotations

import array
import asyncio
import fcntl
import json
import os
import re
import sys
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from csb.domain.audit_chain import GENESIS, compute_hash, verify_chain
from csb.domain.classification import redact
from csb.ports import AuditRecord, AuditVerifyReport

_ROT = re.compile(r"\.(\d{6})$")


FS_IOC_GETFLAGS = 0x80086601  # linux generic; read-only probe (no subprocess)
FS_APPEND_FL = 0x20


def _append_only(path: Path) -> bool | None:
    """True/False = `a` attribute set/unset; None = unknown (non-linux, tmpfs/9p without attrs, unreadable)."""
    if sys.platform != "linux":
        return None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        buf = array.array("i", [0])
        fcntl.ioctl(fd, FS_IOC_GETFLAGS, buf, True)
        return bool(buf[0] & FS_APPEND_FL)
    except OSError:
        return None
    finally:
        os.close(fd)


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
        self._flag = append_only_flag  # kept for compatibility; csb cannot set +a itself (`csb service harden` seals segments)
        self._lock = asyncio.Lock()
        self._head: tuple[int, str] | None = None  # informational only

    # ---- files ----
    def _first_seq(self, p: Path) -> float:
        try:
            with p.open("rb") as f:
                ln = f.readline()
            return int(json.loads(ln)["seq"]) if ln.strip() else float("inf")
        except (OSError, ValueError, KeyError, TypeError):
            return float("inf")

    def _files(self) -> list[Path]:
        """Segments oldest first: `<name>` (first segment) then `<name>.<n>`; legacy renamed layouts ordered by first seq.
        The active segment is the last one."""
        cand = [p for p in self._path.parent.glob(self._path.name + ".*") if _ROT.search(p.name)]
        if self._path.exists():
            cand.append(self._path)
        return sorted(cand, key=lambda p: (self._first_seq(p), p.name))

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

    def _next_segment(self, files: list[Path]) -> Path:
        nums = [int(m.group(1)) for p in files if (m := _ROT.search(p.name))]
        return self._path.with_name(f"{self._path.name}.{(max(nums, default=0) + 1):06d}")

    def _active(self) -> Path:
        """Active segment; rotation (H7) only ever starts a NEW file: nothing is renamed, truncated or rewritten, so
        sealed segments (chattr +a / +i) stay valid and the chain continues via prev_hash."""
        files = self._files()
        if not files:
            return self._path
        last = files[-1]
        try:
            if last.stat().st_size >= self._rotate_bytes:
                return self._next_segment(files)
        except FileNotFoundError:
            pass
        return last

    def _write(self, line: str) -> None:
        target = self._active()
        for attempt in (0, 1):
            try:
                fd = os.open(target, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
                break
            except PermissionError:  # sealed (e.g. immutable) active segment: continue in a new segment
                if attempt:
                    raise
                target = self._next_segment(self._files())
        try:
            try:
                os.fchmod(fd, 0o600)
            except PermissionError:  # +a segment: owner cannot chmod; mode is already set
                pass
            os.write(fd, (line + "\n").encode("utf-8"))
            if self._fsync:
                os.fsync(fd)
        finally:
            os.close(fd)

    # ---- port ----
    def _append_locked(self, event_type: str, payload: Mapping[str, Any]) -> AuditRecord:
        """Exclusive flock across processes; head re-read from disk every time (never cached)."""
        self._path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        lfd = os.open(self._path.with_name(self._path.name + ".lock"), os.O_WRONLY | os.O_CREAT, 0o600)
        try:
            os.fchmod(lfd, 0o600)
            fcntl.flock(lfd, fcntl.LOCK_EX)
            clean = self._clean(json.loads(json.dumps(payload, default=str)))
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

    def segments(self) -> Sequence[Mapping[str, Any]]:
        files = self._files()
        return [{"path": str(p), "append_only": _append_only(p), "active": i == len(files) - 1} for i, p in enumerate(files)]

    def recent(self, event_types: Sequence[str], since: datetime) -> Sequence[AuditRecord]:
        want = set(event_types)
        out = []
        for ln in self._lines():
            try:
                r = _from_line(ln)
            except (ValueError, KeyError, TypeError):
                continue
            if r.event_type in want and r.ts >= since:
                out.append(r)
        return out
