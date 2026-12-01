"""sqlite (stdlib) OAuthStore: 0600, WAL, cross-process safe. Every ATOMIC op = one `BEGIN IMMEDIATE` transaction.

Secrets are never stored: only sha256 hex digests (codes/tokens) cross the port. Datetimes are fixed-format UTC ISO text (sortable).
Refresh-reuse grace (refresh_reuse_grace_s): a refresh token re-presented within grace_s after its rotation is REJECTED
(outcome "reuse_in_grace") and NOTHING is revoked; the successor issued by the first rotation stays valid. The store never
re-issues (it holds hashes only). Beyond the window a re-presentation is "reuse" => grant + all its tokens revoked.
"""
from __future__ import annotations

import asyncio
import dataclasses
import json
import os
import sqlite3
import stat
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, TypeVar

from csb.domain.token_lifecycle import refresh_decision
from csb.errors import OAuthStoreError
from csb.ports import (
    AccessLookup,
    AuthCode,
    AuthTxn,
    CodeTake,
    Grant,
    LockoutState,
    OAuthClient,
    RevokeReason,
    RotateResult,
    TokenRecord,
)

SCHEMA_VERSION = 2
NEVER_USED_CLIENT_S = 3600  # H12: DCR clients with no grant and never used are dropped by gc after 1 h
T = TypeVar("T")
_DT = {"registered_at", "last_used_at", "created_at", "expires_at", "revoked_at", "used_at", "locked_until"}
_TUP = {"redirect_uris", "scopes"}


def _ts(d: datetime) -> str:
    return d.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _enc(o: Any) -> str:
    def f(v: Any) -> Any:
        if isinstance(v, datetime):
            return _ts(v)
        if isinstance(v, tuple | list):
            return [f(x) for x in v]
        return v
    return json.dumps({k: f(v) for k, v in dataclasses.asdict(o).items()}, separators=(",", ":"))


def _dec[T](cls: type[T], raw: str) -> T:
    d = json.loads(raw)
    for k, v in d.items():
        if k in _DT and v is not None:
            d[k] = datetime.fromisoformat(v)
        elif k in _TUP:
            d[k] = tuple(v)
        elif k == "failures":
            d[k] = tuple(datetime.fromisoformat(x) for x in v)
    return cls(**d)


def _migrate_1(c: sqlite3.Connection) -> None:
    for stmt in ["\n        CREATE TABLE clients(client_id TEXT PRIMARY KEY, kind TEXT NOT NULL, registered_at TEXT NOT NULL, last_used_at TEXT, data TEXT NOT NULL)", "\n        CREATE TABLE txns(txn_id TEXT PRIMARY KEY, expires_at TEXT NOT NULL, consent TEXT NOT NULL, data TEXT NOT NULL)", "\n        CREATE TABLE codes(code_hash TEXT PRIMARY KEY, expires_at TEXT NOT NULL, used INTEGER NOT NULL DEFAULT 0, data TEXT NOT NULL)", "\n        CREATE TABLE grants(grant_id TEXT PRIMARY KEY, client_id TEXT NOT NULL, expires_at TEXT NOT NULL, revoked_at TEXT, data TEXT NOT NULL)", "\n        CREATE INDEX grants_client ON grants(client_id)", "\n        CREATE TABLE tokens(token_hash TEXT PRIMARY KEY, kind TEXT NOT NULL, grant_id TEXT NOT NULL, expires_at TEXT NOT NULL,\n                            status TEXT NOT NULL, data TEXT NOT NULL)", "\n        CREATE INDEX tokens_grant ON tokens(grant_id)", "\n        CREATE TABLE lockouts(key TEXT PRIMARY KEY, data TEXT NOT NULL)", "\n        CREATE TABLE registrations(at TEXT NOT NULL)", "\n        CREATE TABLE meta(k TEXT PRIMARY KEY, v TEXT NOT NULL)", "\n        "]:  # executescript would COMMIT the surrounding transaction
        if stmt.strip():
            c.execute(stmt)


def _migrate_2(c: sqlite3.Connection) -> None:
    """Simple model: per-grant CLI consent removed. Pending txns (<=15 min lived, un-redeemed logins) are discarded; the `txns.consent` column
    is dropped by rebuilding the table; the `consented` key is stripped from stored clients. Grants/tokens/lockouts/meta untouched."""
    c.execute("DROP TABLE txns")
    c.execute("CREATE TABLE txns(txn_id TEXT PRIMARY KEY, expires_at TEXT NOT NULL, data TEXT NOT NULL)")
    for cid, raw in c.execute("SELECT client_id, data FROM clients").fetchall():
        d = json.loads(raw)
        if "consented" in d:
            d.pop("consented")
            c.execute("UPDATE clients SET data=? WHERE client_id=?", (json.dumps(d, separators=(",", ":")), cid))


_MIGRATIONS: tuple[Callable[[sqlite3.Connection], None], ...] = (_migrate_1, _migrate_2)  # index i => version i+1
assert len(_MIGRATIONS) == SCHEMA_VERSION


class SqliteOAuthStore:
    def __init__(self, path: Path) -> None:
        self._path = Path(path)
        self._ready = False

    # ---------- plumbing ----------
    def _connect(self) -> sqlite3.Connection:
        p = self._path
        p.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(p, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            mode = stat.S_IMODE(os.fstat(fd).st_mode)
        finally:
            os.close(fd)
        if mode & 0o077:
            raise OAuthStoreError(f"oauth store {p} has insecure permissions {oct(mode)} (need 0600)")
        c = sqlite3.connect(p, timeout=5.0, isolation_level=None)
        c.execute("PRAGMA busy_timeout=5000")
        return c

    def _init(self, c: sqlite3.Connection) -> None:
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("BEGIN IMMEDIATE")
        try:
            ver = c.execute("PRAGMA user_version").fetchone()[0]
            if ver > SCHEMA_VERSION:
                raise OAuthStoreError(f"oauth store schema v{ver} is newer than supported v{SCHEMA_VERSION}")
            for i in range(ver, SCHEMA_VERSION):
                _MIGRATIONS[i](c)
                c.execute(f"PRAGMA user_version={i + 1}")
            c.execute("COMMIT")
        except BaseException:
            c.execute("ROLLBACK")
            raise
        self._ready = True

    def _run(self, fn: Callable[[sqlite3.Connection], T], *, write: bool) -> T:
        try:
            c = self._connect()
            try:
                if not self._ready:
                    self._init(c)
                if not write:
                    return fn(c)
                c.execute("BEGIN IMMEDIATE")
                try:
                    r = fn(c)
                    c.execute("COMMIT")
                    return r
                except BaseException:
                    c.execute("ROLLBACK")
                    raise
            finally:
                c.close()
        except OAuthStoreError:
            raise
        except (sqlite3.Error, json.JSONDecodeError, TypeError, KeyError, ValueError, OSError) as e:
            raise OAuthStoreError(f"oauth store failure: {type(e).__name__}: {e}") from e

    async def _w(self, fn: Callable[[sqlite3.Connection], T]) -> T:
        return await asyncio.to_thread(self._run, fn, write=True)

    async def _r(self, fn: Callable[[sqlite3.Connection], T]) -> T:
        return await asyncio.to_thread(self._run, fn, write=False)

    # ---------- clients ----------
    async def put_client(self, client: OAuthClient) -> None:
        await self._w(lambda c: c.execute(
            "INSERT OR REPLACE INTO clients VALUES(?,?,?,?,?)",
            (client.client_id, client.kind, _ts(client.registered_at),
             _ts(client.last_used_at) if client.last_used_at else None, _enc(client))))

    async def get_client(self, client_id: str) -> OAuthClient | None:
        def f(c: sqlite3.Connection) -> OAuthClient | None:
            r = c.execute("SELECT data FROM clients WHERE client_id=?", (client_id,)).fetchone()
            return _dec(OAuthClient, r[0]) if r else None
        return await self._r(f)

    async def list_clients(self) -> Sequence[OAuthClient]:
        return await self._r(lambda c: [_dec(OAuthClient, r[0]) for r in c.execute("SELECT data FROM clients ORDER BY registered_at, client_id")])

    async def delete_client(self, client_id: str) -> bool:
        """H12: also drops the client's pending txns and unconsumed codes (grants are left to the use case)."""
        def f(c: sqlite3.Connection) -> bool:
            c.execute("DELETE FROM txns WHERE json_extract(data,'$.client_id')=?", (client_id,))
            c.execute("DELETE FROM codes WHERE used=0 AND json_extract(data,'$.client_id')=?", (client_id,))
            return c.execute("DELETE FROM clients WHERE client_id=?", (client_id,)).rowcount > 0
        return await self._w(f)

    async def record_registration(self, at: datetime, window_s: int) -> int:
        def f(c: sqlite3.Connection) -> int:
            lo = _ts(at - timedelta(seconds=window_s))
            c.execute("DELETE FROM registrations WHERE at<=?", (lo,))
            c.execute("INSERT INTO registrations VALUES(?)", (_ts(at),))
            return int(c.execute("SELECT COUNT(*) FROM registrations WHERE at>?", (lo,)).fetchone()[0])
        return await self._w(f)

    # ---------- txns ----------
    async def put_txn(self, txn: AuthTxn) -> None:
        await self._w(lambda c: c.execute("INSERT OR REPLACE INTO txns VALUES(?,?,?)",
                                          (txn.txn_id, _ts(txn.expires_at), _enc(txn))))

    async def get_txn(self, txn_id: str, now: datetime) -> AuthTxn | None:
        def f(c: sqlite3.Connection) -> AuthTxn | None:
            r = c.execute("SELECT data FROM txns WHERE txn_id=? AND expires_at>?", (txn_id, _ts(now))).fetchone()
            return _dec(AuthTxn, r[0]) if r else None
        return await self._r(f)

    async def update_txn(self, txn: AuthTxn) -> None:
        await self._w(lambda c: c.execute("UPDATE txns SET expires_at=?, data=? WHERE txn_id=?",
                                          (_ts(txn.expires_at), _enc(txn), txn.txn_id)))

    async def delete_txn(self, txn_id: str) -> None:
        await self._w(lambda c: c.execute("DELETE FROM txns WHERE txn_id=?", (txn_id,)))

    async def count_txns(self, now: datetime, client_id: str | None = None) -> int:
        def f(c: sqlite3.Connection) -> int:
            if client_id is None:
                return int(c.execute("SELECT COUNT(*) FROM txns WHERE expires_at>?", (_ts(now),)).fetchone()[0])
            return int(c.execute("SELECT COUNT(*) FROM txns WHERE expires_at>? AND json_extract(data,'$.client_id')=?",
                                 (_ts(now), client_id)).fetchone()[0])
        return await self._r(f)

    async def delete_expired_txns(self, now: datetime) -> int:
        return await self._w(lambda c: c.execute("DELETE FROM txns WHERE expires_at<=?", (_ts(now),)).rowcount)

    # ---------- codes ----------
    async def put_code(self, code: AuthCode) -> None:
        await self._w(lambda c: c.execute("INSERT OR REPLACE INTO codes VALUES(?,?,?,?)",
                                          (code.code_hash, _ts(code.expires_at), int(code.used), _enc(code))))

    async def take_code(self, code_hash: str, now: datetime) -> CodeTake:
        """Used => (code, reused=True) even past ttl; fresh+expired => (None, False); fresh => consumed, returned as stored (used=False)."""
        def f(c: sqlite3.Connection) -> CodeTake:
            r = c.execute("SELECT used, expires_at, data FROM codes WHERE code_hash=?", (code_hash,)).fetchone()
            if r is None:
                return CodeTake(None, False)
            code = _dec(AuthCode, r[2])
            if r[0]:
                return CodeTake(dataclasses.replace(code, used=True), True)
            if r[1] <= _ts(now):
                return CodeTake(None, False)
            c.execute("UPDATE codes SET used=1, data=? WHERE code_hash=?",
                      (_enc(dataclasses.replace(code, used=True)), code_hash))
            return CodeTake(code, False)
        return await self._w(f)

    async def peek_code(self, code_hash: str, now: datetime) -> AuthCode | None:
        def f(c: sqlite3.Connection) -> AuthCode | None:
            r = c.execute("SELECT used, expires_at, data FROM codes WHERE code_hash=?", (code_hash,)).fetchone()
            return None if r is None or r[0] or r[1] <= _ts(now) else _dec(AuthCode, r[2])
        return await self._r(f)

    # ---------- grants & tokens ----------
    async def put_grant(self, grant: Grant) -> None:
        await self._w(lambda c: c.execute("INSERT OR REPLACE INTO grants VALUES(?,?,?,?,?)",
                                          (grant.grant_id, grant.client_id, _ts(grant.expires_at),
                                           _ts(grant.revoked_at) if grant.revoked_at else None, _enc(grant))))

    @staticmethod
    def _grant(c: sqlite3.Connection, grant_id: str) -> Grant | None:
        r = c.execute("SELECT data FROM grants WHERE grant_id=?", (grant_id,)).fetchone()
        return _dec(Grant, r[0]) if r else None

    @staticmethod
    def _save_grant(c: sqlite3.Connection, g: Grant) -> None:
        c.execute("UPDATE grants SET expires_at=?, revoked_at=?, data=? WHERE grant_id=?",
                  (_ts(g.expires_at), _ts(g.revoked_at) if g.revoked_at else None, _enc(g), g.grant_id))

    async def get_grant(self, grant_id: str) -> Grant | None:
        return await self._r(lambda c: self._grant(c, grant_id))

    async def list_grants(self, *, active_only: bool, now: datetime) -> Sequence[Grant]:
        q = "SELECT data FROM grants" + (" WHERE revoked_at IS NULL AND expires_at>?" if active_only else "") + " ORDER BY grant_id"
        args = (_ts(now),) if active_only else ()
        return await self._r(lambda c: [_dec(Grant, r[0]) for r in c.execute(q, args)])

    async def put_token(self, token: TokenRecord) -> None:
        await self._w(lambda c: c.execute("INSERT OR REPLACE INTO tokens VALUES(?,?,?,?,?,?)",
                                          (token.token_hash, token.kind, token.grant_id, _ts(token.expires_at),
                                           token.status, _enc(token))))

    @staticmethod
    def _token(c: sqlite3.Connection, h: str) -> TokenRecord | None:
        r = c.execute("SELECT data FROM tokens WHERE token_hash=?", (h,)).fetchone()
        return _dec(TokenRecord, r[0]) if r else None

    @staticmethod
    def _put_token(c: sqlite3.Connection, t: TokenRecord) -> None:
        c.execute("INSERT OR REPLACE INTO tokens VALUES(?,?,?,?,?,?)",
                  (t.token_hash, t.kind, t.grant_id, _ts(t.expires_at), t.status, _enc(t)))

    async def lookup_access(self, token_hash: str, now: datetime) -> AccessLookup | None:
        def f(c: sqlite3.Connection) -> AccessLookup | None:
            t = self._token(c, token_hash)
            if t is None or t.kind != "access" or t.status != "active" or now >= t.expires_at:
                return None
            g = self._grant(c, t.grant_id)
            if g is None or g.revoked_at is not None or now >= g.expires_at:
                return None
            g = dataclasses.replace(g, last_used_at=now)
            self._save_grant(c, g)
            return AccessLookup(t, g)
        return await self._w(f)

    async def rotate_refresh(self, presented_hash: str, new_access: TokenRecord, new_refresh: TokenRecord,
                             now: datetime, grace_s: int) -> RotateResult:
        def f(c: sqlite3.Connection) -> RotateResult:
            t = self._token(c, presented_hash)
            if t is not None and t.kind != "refresh":
                t = None
            g = self._grant(c, t.grant_id) if t else None
            out = refresh_decision(t, g, now, grace_s)
            if out == "ok":
                assert t is not None and g is not None
                if new_access.grant_id != g.grant_id or new_refresh.grant_id != g.grant_id:
                    raise ValueError("successor tokens must belong to the presented token's grant")
                self._put_token(c, dataclasses.replace(t, status="used", used_at=now))
                self._put_token(c, new_access)
                self._put_token(c, new_refresh)
                g = dataclasses.replace(g, last_used_at=now)
                self._save_grant(c, g)
            elif out == "reuse":
                assert g is not None
                g = self._revoke(c, g, "reuse", now) or g
            elif out == "unknown":
                g = None
            return RotateResult(out, g)
        return await self._w(f)

    @classmethod
    def _revoke(cls, c: sqlite3.Connection, g: Grant, reason: RevokeReason, now: datetime) -> Grant | None:
        """Revoke grant + all tokens. Returns the revoked grant, or None if it was already revoked."""
        if g.revoked_at is not None:
            return None
        g = dataclasses.replace(g, revoked_at=now, revoke_reason=reason)
        cls._save_grant(c, g)
        for (raw,) in c.execute("SELECT data FROM tokens WHERE grant_id=? AND status!='revoked'", (g.grant_id,)).fetchall():
            cls._put_token(c, dataclasses.replace(_dec(TokenRecord, raw), status="revoked"))
        return g

    async def revoke_grant(self, grant_id: str, reason: RevokeReason, now: datetime) -> bool:
        def f(c: sqlite3.Connection) -> bool:
            g = self._grant(c, grant_id)
            return g is not None and self._revoke(c, g, reason, now) is not None
        return await self._w(f)

    def _revoke_where(self, c: sqlite3.Connection, where: str, args: tuple[Any, ...], reason: RevokeReason, now: datetime) -> int:
        rows = c.execute(f"SELECT data FROM grants WHERE revoked_at IS NULL{where}", args).fetchall()
        return sum(self._revoke(c, _dec(Grant, r[0]), reason, now) is not None for r in rows)

    async def revoke_client(self, client_id: str, reason: RevokeReason, now: datetime) -> int:
        return await self._w(lambda c: self._revoke_where(c, " AND client_id=?", (client_id,), reason, now))

    async def revoke_all(self, reason: RevokeReason, now: datetime) -> int:
        return await self._w(lambda c: self._revoke_where(c, "", (), reason, now))

    # ---------- throttling / replay ----------
    async def get_lockout(self, key: str) -> LockoutState:
        def f(c: sqlite3.Connection) -> LockoutState:
            r = c.execute("SELECT data FROM lockouts WHERE key=?", (key,)).fetchone()
            return _dec(LockoutState, r[0]) if r else LockoutState(key=key)
        return await self._r(f)

    async def put_lockout(self, state: LockoutState) -> None:
        await self._w(lambda c: c.execute("INSERT OR REPLACE INTO lockouts VALUES(?,?)", (state.key, _enc(state))))

    async def clear_lockouts(self) -> None:
        await self._w(lambda c: c.execute("DELETE FROM lockouts"))

    async def claim_totp_step(self, step: int) -> bool:
        def f(c: sqlite3.Connection) -> bool:
            r = c.execute("SELECT v FROM meta WHERE k='last_totp_step'").fetchone()
            if r is not None and step <= int(r[0]):
                return False
            c.execute("INSERT OR REPLACE INTO meta VALUES('last_totp_step',?)", (str(step),))
            return True
        return await self._w(f)

    async def gc(self, now: datetime, client_idle_days: int) -> int:
        def f(c: sqlite3.Connection) -> int:
            n, t = 0, _ts(now)
            for sql, a in (
                ("DELETE FROM txns WHERE expires_at<=?", (t,)),
                ("DELETE FROM codes WHERE expires_at<=?", (t,)),
                ("DELETE FROM tokens WHERE expires_at<=?", (t,)),
                ("DELETE FROM tokens WHERE grant_id IN (SELECT grant_id FROM grants WHERE expires_at<=?)", (t,)),
                ("DELETE FROM grants WHERE expires_at<=?", (t,)),
                (("DELETE FROM clients WHERE kind='dcr' AND client_id NOT IN (SELECT client_id FROM grants) "
                  "AND (COALESCE(last_used_at, registered_at)<=? OR (last_used_at IS NULL AND registered_at<=?))"),
                 (_ts(now - timedelta(days=client_idle_days)), _ts(now - timedelta(seconds=NEVER_USED_CLIENT_S)))),
            ):
                n += c.execute(sql, a).rowcount
            c.execute("DELETE FROM registrations WHERE at<=?", (_ts(now - timedelta(days=1)),))
            return n
        return await self._w(f)
