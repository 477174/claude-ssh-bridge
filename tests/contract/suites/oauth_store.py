"""OAuthStore contract suite. Subclass in a test module and provide fixture `store` (fake | sqlite). No sqlite-only assertions here."""
from __future__ import annotations

import asyncio
import hashlib
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from csb.ports import (
    AuthCode,
    AuthTxn,
    Grant,
    LockoutState,
    OAuthClient,
    TokenRecord,
)

T0 = datetime(2030, 1, 1, tzinfo=UTC)


def h(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def client(cid="c1", kind="dcr", at=T0, **kw) -> OAuthClient:
    return OAuthClient(client_id=cid, client_name="Claude", redirect_uris=("https://claude.ai/api/mcp/auth_callback",), kind=kind,
                       registered_at=at, **kw)


def txn(tid="t1", *, ttl=300, now=T0) -> AuthTxn:
    return AuthTxn(txn_id=tid, csrf="csrf", client_id="c1", redirect_uri="https://claude.ai/api/mcp/auth_callback",
                   redirect_uri_provided_explicitly=True, code_challenge="x" * 43, scopes=("csb",), state="st",
                   resource="https://h/mcp", created_at=now, expires_at=now + timedelta(seconds=ttl))


def code(name="code1", *, ttl=60, gid="g1") -> AuthCode:
    return AuthCode(code_hash=h(name), grant_id=gid, client_id="c1", redirect_uri="https://claude.ai/api/mcp/auth_callback",
                    redirect_uri_provided_explicitly=True, code_challenge="x" * 43, scopes=("csb",), resource="https://h/mcp",
                    expires_at=T0 + timedelta(seconds=ttl))


def grant(gid="g1", cid="c1", *, days=30, now=T0) -> Grant:
    return Grant(grant_id=gid, client_id=cid, subject="owner", scopes=("csb",), resource="https://h/mcp", created_at=now,
                 expires_at=now + timedelta(days=days))


def tok(name: str, kind="access", gid="g1", *, ttl=3600, **kw) -> TokenRecord:
    return TokenRecord(token_hash=h(name), kind=kind, grant_id=gid, expires_at=T0 + timedelta(seconds=ttl), **kw)


async def seed_session(store, gid="g1", cid="c1") -> None:
    await store.put_client(client(cid))
    await store.put_grant(grant(gid, cid))
    await store.put_token(tok(f"a-{gid}", "access", gid))
    await store.put_token(tok(f"r-{gid}", "refresh", gid, ttl=86400))


async def rotate(store, presented: str, n: str, *, now=T0, grace=0, gid="g1"):
    return await store.rotate_refresh(h(presented), tok(f"a{n}", "access", gid), tok(f"r{n}", "refresh", gid, ttl=86400), now, grace)


class OAuthStoreContract:
    @pytest.mark.parametrize("reason", ["off", "idle", "panic", "migration"])
    async def test_revoke_all_reasons_kill_tokens(self, store, reason):
        await seed_session(store, "g1")
        await seed_session(store, "g2")
        assert await store.revoke_all(reason, T0) == 2
        assert (await store.get_grant("g1")).revoke_reason == reason
        assert await store.lookup_access(h("a-g1"), T0) is None and await store.lookup_access(h("a-g2"), T0) is None
        assert await store.list_grants(active_only=True, now=T0) == []
        assert (await rotate(store, "r-g1", "x")).outcome != "ok"

    # ---- clients / registrations ----
    async def test_client_roundtrip_list_delete(self, store):
        c = client("c1", last_used_at=T0 + timedelta(seconds=5))
        await store.put_client(c)
        await store.put_client(client("c2", "cimd", at=T0 + timedelta(seconds=1)))
        assert await store.get_client("c1") == c
        assert [x.client_id for x in await store.list_clients()] == ["c1", "c2"]
        assert await store.delete_client("c1") is True and await store.delete_client("c1") is False
        assert await store.get_client("c1") is None

    async def test_record_registration_counts_window(self, store):
        assert await store.record_registration(T0, 3600) == 1
        assert await store.record_registration(T0 + timedelta(seconds=10), 3600) == 2
        assert await store.record_registration(T0 + timedelta(seconds=3601), 3600) == 2  # first fell out of the window

    # ---- txns ----
    async def test_txn_lifecycle_and_expiry(self, store):
        t = txn()
        await store.put_txn(t)
        assert await store.get_txn("t1", T0) == t
        assert await store.get_txn("t1", T0 + timedelta(seconds=300)) is None  # expires_at is exclusive
        t2 = replace(t, state="st2")
        await store.update_txn(t2)
        assert await store.get_txn("t1", T0) == t2
        await store.delete_txn("t1")
        await store.delete_txn("t1")  # idempotent
        assert await store.get_txn("t1", T0) is None

    async def test_update_missing_txn_does_not_create(self, store):
        await store.update_txn(txn("ghost"))
        assert await store.get_txn("ghost", T0) is None

    # ---- codes ----
    async def test_take_code_single_use(self, store):
        c = code()
        await store.put_code(c)
        first = await store.take_code(c.code_hash, T0)
        assert first.code == c and first.reused is False
        second = await store.take_code(c.code_hash, T0)
        assert second.reused is True and second.code is not None and second.code.grant_id == "g1"

    async def test_peek_code_readonly(self, store):
        c = code(ttl=60)
        await store.put_code(c)
        assert await store.peek_code(c.code_hash, T0) == c
        assert await store.peek_code(c.code_hash, T0) == c  # never consumes
        assert await store.peek_code(h("nope"), T0) is None
        assert await store.peek_code(c.code_hash, T0 + timedelta(seconds=60)) is None
        assert (await store.take_code(c.code_hash, T0)).code == c
        assert await store.peek_code(c.code_hash, T0) is None  # used

    async def test_take_code_unknown_and_expired(self, store):
        assert (await store.take_code(h("nope"), T0)).code is None
        await store.put_code(code(ttl=60))
        r = await store.take_code(h("code1"), T0 + timedelta(seconds=60))
        assert r.code is None and r.reused is False

    async def test_take_code_concurrent_exactly_one_winner(self, store):
        await store.put_code(code())
        rs = await asyncio.gather(*(store.take_code(h("code1"), T0) for _ in range(20)))
        assert sum(r.code is not None and not r.reused for r in rs) == 1
        assert sum(r.reused for r in rs) == 19

    # ---- grants / tokens / access ----
    async def test_grant_roundtrip_and_list_active(self, store):
        g = grant()
        await store.put_grant(g)
        await store.put_grant(grant("g2", days=1))
        assert await store.get_grant("g1") == g
        assert len(await store.list_grants(active_only=True, now=T0)) == 2
        assert [x.grant_id for x in await store.list_grants(active_only=True, now=T0 + timedelta(days=2))] == ["g1"]
        await store.revoke_grant("g1", "cli", T0)
        assert [x.grant_id for x in await store.list_grants(active_only=True, now=T0)] == ["g2"]
        assert len(await store.list_grants(active_only=False, now=T0)) == 2

    async def test_lookup_access_ok_touches_last_used(self, store):
        await seed_session(store)
        now = T0 + timedelta(seconds=5)
        r = await store.lookup_access(h("a-g1"), now)
        assert r is not None and r.grant.grant_id == "g1" and r.token.kind == "access"
        assert (await store.get_grant("g1")).last_used_at == now

    async def test_lookup_access_rejections(self, store):
        await seed_session(store)
        assert await store.lookup_access(h("nope"), T0) is None
        assert await store.lookup_access(h("r-g1"), T0) is None  # refresh token is not an access token
        assert await store.lookup_access(h("a-g1"), T0 + timedelta(seconds=3600)) is None  # expired
        assert await store.lookup_access(h("a-g1"), T0 + timedelta(days=31)) is None  # grant expired (token would be too)

    async def test_lookup_access_after_revoke(self, store):
        await seed_session(store)
        assert await store.revoke_grant("g1", "cli", T0) is True
        assert await store.revoke_grant("g1", "cli", T0) is False  # already revoked
        assert await store.lookup_access(h("a-g1"), T0) is None
        g = await store.get_grant("g1")
        assert g.revoked_at == T0 and g.revoke_reason == "cli"

    async def test_revoke_unknown_grant(self, store):
        assert await store.revoke_grant("zzz", "cli", T0) is False

    async def test_revoke_client_and_all(self, store):
        await seed_session(store, "g1", "c1")
        await seed_session(store, "g2", "c2")
        await seed_session(store, "g3", "c2")
        assert await store.revoke_client("c2", "client_deleted", T0) == 2
        assert await store.revoke_client("c2", "client_deleted", T0) == 0
        assert await store.lookup_access(h("a-g1"), T0) is not None
        assert await store.revoke_all("panic", T0) == 1
        assert await store.revoke_all("panic", T0) == 0
        for g in ("g1", "g2", "g3"):
            assert await store.lookup_access(h(f"a-{g}"), T0) is None
        assert (await store.get_grant("g1")).revoke_reason == "panic"
        assert (await store.get_grant("g2")).revoke_reason == "client_deleted"  # first reason kept

    # ---- refresh rotation ----
    async def test_rotate_ok_then_new_tokens_work(self, store):
        await seed_session(store)
        now = T0 + timedelta(seconds=10)
        r = await rotate(store, "r-g1", "2", now=now)
        assert r.outcome == "ok" and r.grant is not None and r.grant.grant_id == "g1"
        assert await store.lookup_access(h("a2"), now) is not None
        again = await rotate(store, "r2", "3", now=now)  # successor rotates too
        assert again.outcome == "ok"

    async def test_rotate_unknown_and_wrong_kind(self, store):
        await seed_session(store)
        r = await rotate(store, "nope", "2")
        assert r.outcome == "unknown" and r.grant is None
        assert (await rotate(store, "a-g1", "2")).outcome == "unknown"  # access token presented as refresh
        assert await store.lookup_access(h("a2"), T0) is None  # nothing inserted

    async def test_rotate_expired_refresh(self, store):
        await store.put_client(client())
        await store.put_grant(grant())
        await store.put_token(tok("r-old", "refresh", ttl=100))
        assert (await rotate(store, "r-old", "2", now=T0 + timedelta(seconds=100))).outcome == "expired"

    async def test_rotate_grant_expired_and_revoked(self, store):
        await seed_session(store)
        assert (await rotate(store, "r-g1", "2", now=T0 + timedelta(days=31))).outcome == "expired"
        await store.revoke_grant("g1", "cli", T0)
        assert (await rotate(store, "r-g1", "3")).outcome == "revoked"

    async def test_rotate_reuse_revokes_family(self, store):
        await seed_session(store)
        assert (await rotate(store, "r-g1", "2")).outcome == "ok"
        late = T0 + timedelta(seconds=30)
        r = await rotate(store, "r-g1", "3", now=late, grace=0)
        assert r.outcome == "reuse" and r.grant is not None and r.grant.revoke_reason == "reuse"
        assert await store.lookup_access(h("a2"), late) is None  # successor access revoked
        assert (await rotate(store, "r2", "4", now=late)).outcome == "revoked"  # successor refresh revoked
        assert await store.lookup_access(h("a3"), late) is None  # reuse attempt inserted nothing

    async def test_rotate_grace_window_rejects_without_revoking(self, store):
        """refresh_reuse_grace_s semantics: re-presentation within grace => rejected, nothing revoked, successor stays valid."""
        await seed_session(store)
        assert (await rotate(store, "r-g1", "2", now=T0, grace=10)).outcome == "ok"
        r = await rotate(store, "r-g1", "3", now=T0 + timedelta(seconds=10), grace=10)  # boundary inclusive
        assert r.outcome == "reuse_in_grace"
        assert (await store.get_grant("g1")).revoked_at is None
        assert await store.lookup_access(h("a2"), T0) is not None
        assert await store.lookup_access(h("a3"), T0) is None  # no new tokens issued on a grace hit
        assert (await rotate(store, "r2", "4", now=T0 + timedelta(seconds=11), grace=10)).outcome == "ok"  # successor still rotates

    async def test_rotate_after_grace_is_reuse(self, store):
        await seed_session(store)
        await rotate(store, "r-g1", "2", now=T0, grace=10)
        r = await rotate(store, "r-g1", "3", now=T0 + timedelta(seconds=11), grace=10)
        assert r.outcome == "reuse"
        assert (await store.get_grant("g1")).revoke_reason == "reuse"

    async def test_rotate_concurrent_exactly_one_winner(self, store):
        await seed_session(store)
        rs = await asyncio.gather(*(rotate(store, "r-g1", f"n{i}", grace=0) for i in range(20)))
        outs = [r.outcome for r in rs]
        assert outs.count("ok") == 1, outs
        assert set(outs) <= {"ok", "reuse", "revoked"} and "reuse" in outs
        assert (await store.get_grant("g1")).revoke_reason == "reuse"
        for i in range(20):  # nothing survives the family revoke
            assert await store.lookup_access(h(f"an{i}"), T0) is None

    # ---- lockouts / TOTP step ----
    async def test_lockout_roundtrip_default_and_clear(self, store):
        assert await store.get_lockout("global") == LockoutState(key="global")
        s = LockoutState(key="client:c1", failures=(T0, T0 + timedelta(seconds=1)), level=2, locked_until=T0 + timedelta(minutes=2))
        await store.put_lockout(s)
        assert await store.get_lockout("client:c1") == s
        await store.clear_lockouts()
        assert await store.get_lockout("client:c1") == LockoutState(key="client:c1")

    async def test_claim_totp_step_monotonic(self, store):
        assert await store.claim_totp_step(100) is True
        assert await store.claim_totp_step(100) is False
        assert await store.claim_totp_step(99) is False
        assert await store.claim_totp_step(101) is True

    async def test_claim_totp_step_race(self, store):
        rs = await asyncio.gather(*(store.claim_totp_step(500) for _ in range(20)))
        assert sum(rs) == 1
        rs = await asyncio.gather(*(store.claim_totp_step(600 + i) for i in range(10)))
        assert rs.count(True) >= 1 and await store.claim_totp_step(600) is False  # monotonic: never accepts <= max claimed

    # ---- H9 / H12 ----
    async def test_count_txns_global_per_client_and_expiry(self, store):
        await store.put_txn(txn("a", ttl=10))
        await store.put_txn(txn("b", ttl=1000))
        await store.put_txn(replace(txn("c", ttl=1000), client_id="c2"))
        now = T0 + timedelta(seconds=5)
        assert await store.count_txns(now) == 3
        assert await store.count_txns(now, "c1") == 2 and await store.count_txns(now, "c2") == 1
        assert await store.count_txns(T0 + timedelta(seconds=11)) == 2  # expired not counted

    async def test_delete_expired_txns(self, store):
        await store.put_txn(txn("a", ttl=10))
        await store.put_txn(txn("b", ttl=1000))
        assert await store.delete_expired_txns(T0 + timedelta(seconds=11)) == 1
        assert await store.count_txns(T0) == 1 and await store.get_txn("b", T0) is not None

    async def test_delete_client_cascades_txns_and_unconsumed_codes(self, store):
        await store.put_client(client("c1"))
        await store.put_client(client("c2"))
        await store.put_txn(txn("t1"))
        await store.put_txn(replace(txn("t2"), client_id="c2"))
        await store.put_code(code("k1"))
        await store.put_code(replace(code("k2"), client_id="c2"))
        assert await store.delete_client("c1") is True
        assert await store.get_txn("t1", T0) is None and await store.get_txn("t2", T0) is not None
        assert await store.peek_code(h("k1"), T0) is None and await store.peek_code(h("k2"), T0) is not None

    async def test_gc_drops_never_used_dcr_client_after_one_hour(self, store):
        await store.put_client(client("fresh", at=T0 - timedelta(minutes=30)))
        await store.put_client(client("stale", at=T0 - timedelta(hours=2)))
        await store.put_client(client("stale-cimd", "cimd", at=T0 - timedelta(hours=2)))
        await store.put_client(client("stale-granted", at=T0 - timedelta(hours=2)))
        await store.put_grant(grant("gg", "stale-granted"))
        await store.gc(T0, 30)
        assert {c.client_id for c in await store.list_clients()} == {"fresh", "stale-cimd", "stale-granted"}

    # ---- gc ----
    async def test_gc_removes_only_expired_and_idle_dcr(self, store):
        await store.put_txn(txn("old", ttl=10))
        await store.put_txn(txn("live", ttl=10_000))
        await store.put_code(code("c-old", ttl=10))
        await store.put_code(code("c-live", ttl=10_000))
        await store.put_client(client("idle", at=T0 - timedelta(days=40)))
        await store.put_client(client("idle-cimd", "cimd", at=T0 - timedelta(days=40)))
        await store.put_client(client("recent", at=T0 - timedelta(seconds=10)))
        await store.put_client(client("used", at=T0 - timedelta(days=40), last_used_at=T0 - timedelta(days=1)))
        await store.put_client(client("withgrant", at=T0 - timedelta(days=40)))
        await store.put_grant(grant("gw", "withgrant", days=60))
        await seed_session(store, "gx", "c9")
        await store.put_grant(grant("gdead", "c9", days=1))
        await store.put_token(tok("a-gdead", "access", "gdead", ttl=10_000_000))
        n = await store.gc(T0 + timedelta(seconds=100), 30)
        assert n == 1 + 1 + 1  # txn + code + idle dcr  (no grants/tokens expired yet)
        assert await store.get_txn("live", T0 + timedelta(seconds=100)) is not None
        assert {c.client_id for c in await store.list_clients()} == {"idle-cimd", "recent", "used", "withgrant", "c9"}
        n2 = await store.gc(T0 + timedelta(days=2), 30)
        assert n2 >= 3  # gdead grant + its token + expired access tokens
        assert await store.get_grant("gdead") is None and await store.get_grant("gx") is not None
        assert await store.lookup_access(h("a-gdead"), T0) is None
