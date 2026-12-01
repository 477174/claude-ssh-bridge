"""In-memory OAuthStore with the exact semantics of SqliteOAuthStore (shared contract suite). Single event loop => each method is atomic."""
from __future__ import annotations

import dataclasses
from collections.abc import Sequence
from datetime import datetime, timedelta

from csb.adapters.oauth_store_sqlite import (
    NEVER_USED_CLIENT_S,
    refresh_decision,  # WP1's domain fn when merged, frozen-spec fallback before
)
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


class FakeOAuthStore:
    def __init__(self) -> None:
        self.clients: dict[str, OAuthClient] = {}
        self.txns: dict[str, AuthTxn] = {}
        self.codes: dict[str, AuthCode] = {}
        self.grants: dict[str, Grant] = {}
        self.tokens: dict[str, TokenRecord] = {}
        self.lockouts: dict[str, LockoutState] = {}
        self.registrations: list[datetime] = []
        self.last_step: int | None = None

    # clients
    async def put_client(self, client: OAuthClient) -> None:
        self.clients[client.client_id] = client

    async def get_client(self, client_id: str) -> OAuthClient | None:
        return self.clients.get(client_id)

    async def list_clients(self) -> Sequence[OAuthClient]:
        return sorted(self.clients.values(), key=lambda c: (c.registered_at, c.client_id))

    async def delete_client(self, client_id: str) -> bool:
        """H12: also drops the client's pending txns and unconsumed codes (grants are left to the use case)."""
        for k in [k for k, t in self.txns.items() if t.client_id == client_id]:
            del self.txns[k]
        for k in [k for k, c in self.codes.items() if c.client_id == client_id and not c.used]:
            del self.codes[k]
        return self.clients.pop(client_id, None) is not None

    async def record_registration(self, at: datetime, window_s: int) -> int:
        lo = at - timedelta(seconds=window_s)
        self.registrations = [r for r in self.registrations if r > lo]
        self.registrations.append(at)
        return len(self.registrations)

    # txns
    async def put_txn(self, txn: AuthTxn) -> None:
        self.txns[txn.txn_id] = txn

    async def get_txn(self, txn_id: str, now: datetime) -> AuthTxn | None:
        t = self.txns.get(txn_id)
        return t if t and t.expires_at > now else None

    async def update_txn(self, txn: AuthTxn) -> None:
        if txn.txn_id in self.txns:
            self.txns[txn.txn_id] = txn

    async def delete_txn(self, txn_id: str) -> None:
        self.txns.pop(txn_id, None)

    async def count_txns(self, now: datetime, client_id: str | None = None) -> int:
        return sum(1 for t in self.txns.values() if t.expires_at > now and (client_id is None or t.client_id == client_id))

    async def delete_expired_txns(self, now: datetime) -> int:
        dead = [k for k, t in self.txns.items() if t.expires_at <= now]
        for k in dead:
            del self.txns[k]
        return len(dead)

    async def pending_consents(self, now: datetime) -> Sequence[AuthTxn]:
        return sorted((t for t in self.txns.values() if t.consent == "pending" and t.expires_at > now),
                      key=lambda t: (t.expires_at, t.txn_id))

    # codes
    async def put_code(self, code: AuthCode) -> None:
        self.codes[code.code_hash] = code

    async def take_code(self, code_hash: str, now: datetime) -> CodeTake:
        c = self.codes.get(code_hash)
        if c is None:
            return CodeTake(None, False)
        if c.used:
            return CodeTake(c, True)
        if c.expires_at <= now:
            return CodeTake(None, False)
        self.codes[code_hash] = dataclasses.replace(c, used=True)
        return CodeTake(c, False)

    async def peek_code(self, code_hash: str, now: datetime) -> AuthCode | None:
        c = self.codes.get(code_hash)
        return None if c is None or c.used or c.expires_at <= now else c

    # grants & tokens
    async def put_grant(self, grant: Grant) -> None:
        self.grants[grant.grant_id] = grant

    async def get_grant(self, grant_id: str) -> Grant | None:
        return self.grants.get(grant_id)

    async def list_grants(self, *, active_only: bool, now: datetime) -> Sequence[Grant]:
        return sorted((g for g in self.grants.values() if not active_only or (g.revoked_at is None and g.expires_at > now)),
                      key=lambda g: g.grant_id)

    async def put_token(self, token: TokenRecord) -> None:
        self.tokens[token.token_hash] = token

    async def lookup_access(self, token_hash: str, now: datetime) -> AccessLookup | None:
        t = self.tokens.get(token_hash)
        if t is None or t.kind != "access" or t.status != "active" or now >= t.expires_at:
            return None
        g = self.grants.get(t.grant_id)
        if g is None or g.revoked_at is not None or now >= g.expires_at:
            return None
        g = dataclasses.replace(g, last_used_at=now)
        self.grants[g.grant_id] = g
        return AccessLookup(t, g)

    async def rotate_refresh(self, presented_hash: str, new_access: TokenRecord, new_refresh: TokenRecord,
                             now: datetime, grace_s: int) -> RotateResult:
        t = self.tokens.get(presented_hash)
        if t is not None and t.kind != "refresh":
            t = None
        g = self.grants.get(t.grant_id) if t else None
        out = refresh_decision(t, g, now, grace_s)
        if out == "ok":
            assert t is not None and g is not None
            if new_access.grant_id != g.grant_id or new_refresh.grant_id != g.grant_id:
                raise ValueError("successor tokens must belong to the presented token's grant")
            self.tokens[t.token_hash] = dataclasses.replace(t, status="used", used_at=now)
            self.tokens[new_access.token_hash] = new_access
            self.tokens[new_refresh.token_hash] = new_refresh
            g = self.grants[g.grant_id] = dataclasses.replace(g, last_used_at=now)
        elif out == "reuse":
            assert g is not None
            g = self._revoke(g, "reuse", now) or g
        elif out == "unknown":
            g = None
        return RotateResult(out, g)

    def _revoke(self, g: Grant, reason: RevokeReason, now: datetime) -> Grant | None:
        if g.revoked_at is not None:
            return None
        g = self.grants[g.grant_id] = dataclasses.replace(g, revoked_at=now, revoke_reason=reason)
        for h, t in self.tokens.items():
            if t.grant_id == g.grant_id and t.status != "revoked":
                self.tokens[h] = dataclasses.replace(t, status="revoked")
        return g

    async def revoke_grant(self, grant_id: str, reason: RevokeReason, now: datetime) -> bool:
        g = self.grants.get(grant_id)
        return g is not None and self._revoke(g, reason, now) is not None

    async def revoke_client(self, client_id: str, reason: RevokeReason, now: datetime) -> int:
        return sum(self._revoke(g, reason, now) is not None for g in list(self.grants.values()) if g.client_id == client_id)

    async def revoke_all(self, reason: RevokeReason, now: datetime) -> int:
        return sum(self._revoke(g, reason, now) is not None for g in list(self.grants.values()))

    # throttling / replay
    async def get_lockout(self, key: str) -> LockoutState:
        return self.lockouts.get(key) or LockoutState(key=key)

    async def put_lockout(self, state: LockoutState) -> None:
        self.lockouts[state.key] = state

    async def clear_lockouts(self) -> None:
        self.lockouts.clear()

    async def claim_totp_step(self, step: int) -> bool:
        if self.last_step is not None and step <= self.last_step:
            return False
        self.last_step = step
        return True

    async def gc(self, now: datetime, client_idle_days: int) -> int:
        n = 0
        for d, pred in (
            (self.txns, lambda v: v.expires_at <= now),
            (self.codes, lambda v: v.expires_at <= now),
            (self.tokens, lambda v: v.expires_at <= now or (g := self.grants.get(v.grant_id)) is not None and g.expires_at <= now),
            (self.grants, lambda v: v.expires_at <= now),
        ):
            dead = [k for k, v in d.items() if pred(v)]
            for k in dead:
                del d[k]
            n += len(dead)
        cut = now - timedelta(days=client_idle_days)
        used = {g.client_id for g in self.grants.values()}
        never = now - timedelta(seconds=NEVER_USED_CLIENT_S)
        dead = [k for k, c in self.clients.items()
                if c.kind == "dcr" and k not in used
                and ((c.last_used_at or c.registered_at) <= cut or (c.last_used_at is None and c.registered_at <= never))]
        for k in dead:
            del self.clients[k]
        self.registrations = [r for r in self.registrations if r > now - timedelta(days=1)]
        return n + len(dead)
