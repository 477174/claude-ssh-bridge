"""Out-of-band approval channel ("cli"): pending queue (memory + pending.json 0600) decided via control socket."""
from __future__ import annotations

import asyncio
import json
import os
from collections.abc import Awaitable, Callable, Sequence
from pathlib import Path
from typing import Any

from csb.errors import ApprovalNotFoundError
from csb.ports import ApprovalDecision, ApprovalRequest, Clock, Notification

MIN_PREFIX = 6


def approval_notification(
    req: ApprovalRequest, *, preview_chars: int = 80, redact: Callable[[str], str] = lambda s: s
) -> Notification:
    """Push text: request id + alias + short command preview + CLI hint. No approve links, no secrets."""
    cmd = redact(" ".join(req.argv))
    if len(cmd) > preview_chars:
        cmd = cmd[:preview_chars] + "…"
    short = req.approval_id[:MIN_PREFIX + 2]
    return Notification(
        title=f"csb approval: {req.alias}",
        body=(f"request {req.request_id}\nalias: {req.alias}\ncmd: {cmd}\n"
              f"approve: csb approve {short}\ndeny: csb deny {short}"),
        approval_id=req.approval_id, priority="high",
    )


class CliApprovalChannel:
    name = "cli"

    def __init__(self, state_dir: Path, clock: Clock) -> None:
        self._file = Path(state_dir).expanduser() / "pending.json"
        self._clock = clock
        self._pending: dict[str, tuple[ApprovalRequest, asyncio.Future[ApprovalDecision]]] = {}
        self._persist()  # orphans from a previous run have no waiter: drop

    def _persist(self) -> None:
        self._file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        data = [
            {"approval_id": r.approval_id, "request_id": r.request_id, "alias": r.alias,
             "argv": list(r.argv), "expires_at": r.expires_at.isoformat()}
            for r, _ in self._pending.values()
        ]
        tmp = self._file.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            if os.geteuid() == 0:  # root CLI: keep the state dir's owner (service user), never root's/other gid
                st = self._file.parent.stat()
                os.fchown(f.fileno(), st.st_uid, st.st_gid)
            json.dump(data, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self._file)

    async def request(self, req: ApprovalRequest) -> ApprovalDecision:
        fut: asyncio.Future[ApprovalDecision] = asyncio.get_running_loop().create_future()
        self._pending[req.approval_id] = (req, fut)
        self._persist()
        try:
            left = (req.expires_at - self._clock.now()).total_seconds()
            if left <= 0:
                raise TimeoutError
            return await asyncio.wait_for(asyncio.shield(fut), timeout=left)
        except TimeoutError:
            return ApprovalDecision(req.approval_id, req.request_hash, "expired", self.name, "")
        except asyncio.CancelledError:
            raise
        finally:
            self._pending.pop(req.approval_id, None)
            self._persist()

    async def cancel(self, approval_id: str) -> None:
        item = self._pending.pop(approval_id, None)
        if item and not item[1].done():
            item[1].cancel()
        self._persist()

    def pending(self) -> list[ApprovalRequest]:
        return [r for r, _ in self._pending.values()]

    def resolve(self, prefix: str) -> ApprovalRequest:
        if len(prefix) < MIN_PREFIX:
            raise ApprovalNotFoundError("id prefix too short")
        hits = [r for r, _ in self._pending.values() if r.approval_id.startswith(prefix)]
        if len(hits) != 1:
            raise ApprovalNotFoundError("no unique pending approval for prefix")
        return hits[0]

    async def decide(self, approval_id: str, verdict: str, approver: str) -> ApprovalDecision:
        """OOB seam (`csb approve|deny`, control socket, tests): verdict "granted"|"denied"; approval_id = full id or unique prefix (>= 6 chars)."""
        if verdict not in ("granted", "denied"):
            raise ValueError(f"verdict must be 'granted' or 'denied', got {verdict!r}")
        req = self.resolve(approval_id)
        fut = self._pending[req.approval_id][1]
        if fut.done():
            raise ApprovalNotFoundError("already decided")
        d = ApprovalDecision(
            req.approval_id, req.request_hash, "granted" if verdict == "granted" else "denied", self.name, approver
        )
        fut.set_result(d)
        return d


Ops = dict[str, Callable[[dict[str, Any], int], Awaitable[Any]]]  # (args, peer_uid) -> data


def approval_ops(ch: CliApprovalChannel) -> Ops:
    """Control-socket ops for `csb pending|approve|deny`. Approver recorded as the verified peer uid."""
    def _view(r: ApprovalRequest) -> dict[str, Any]:
        return {"approval_id": r.approval_id, "request_id": r.request_id, "alias": r.alias,
                "argv": list(r.argv), "expires_at": r.expires_at.isoformat(), "reason": r.reason}

    async def pending(_: dict[str, Any], __: int) -> Sequence[dict[str, Any]]:
        return [_view(r) for r in ch.pending()]

    async def approve(a: dict[str, Any], uid: int) -> dict[str, Any]:
        return {"approval_id": (await ch.decide(str(a["id"]), "granted", f"uid:{uid}")).approval_id}

    async def deny(a: dict[str, Any], uid: int) -> dict[str, Any]:
        return {"approval_id": (await ch.decide(str(a["id"]), "denied", f"uid:{uid}")).approval_id}

    return {"pending": pending, "approve": approve, "deny": deny}
