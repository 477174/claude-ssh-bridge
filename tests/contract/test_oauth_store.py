from __future__ import annotations

import asyncio
import multiprocessing as mp
import os
import sqlite3
import stat

import pytest

from csb.adapters.oauth_store_sqlite import SCHEMA_VERSION, SqliteOAuthStore
from csb.errors import OAuthStoreError
from tests.contract.suites.oauth_store import (
    T0,
    OAuthStoreContract,
    client,
    code,
    h,
    rotate,
    seed_session,
    tok,
)
from tests.fakes.oauth_store import FakeOAuthStore


@pytest.fixture(params=["fake", "sqlite"])
def store(request, tmp_path):
    return FakeOAuthStore() if request.param == "fake" else SqliteOAuthStore(tmp_path / "oauth.db")


class TestOAuthStoreContract(OAuthStoreContract):
    pass


# ---------------- sqlite-specific ----------------
def _db(tmp_path):
    return tmp_path / "state" / "oauth.db"


async def test_file_created_0600_with_sidecars(tmp_path):
    s = SqliteOAuthStore(_db(tmp_path))
    await seed_session(s)
    for p in _db(tmp_path).parent.glob("oauth.db*"):
        assert stat.S_IMODE(p.stat().st_mode) == 0o600, p


async def test_insecure_perms_rejected(tmp_path):
    s = SqliteOAuthStore(_db(tmp_path))
    await s.put_client(client())
    os.chmod(_db(tmp_path), 0o644)
    with pytest.raises(OAuthStoreError):
        await SqliteOAuthStore(_db(tmp_path)).get_client("c1")
    with pytest.raises(OAuthStoreError):
        await s.get_client("c1")  # checked on every connect, not only first use


async def test_pragmas_and_schema_version(tmp_path):
    await SqliteOAuthStore(_db(tmp_path)).put_client(client())
    c = sqlite3.connect(_db(tmp_path))
    assert c.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    assert c.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
    tables = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"clients", "txns", "codes", "grants", "tokens", "lockouts", "registrations", "meta"} <= tables


async def test_migration_from_unversioned_empty_db_and_reopen_idempotent(tmp_path):
    p = _db(tmp_path)
    p.parent.mkdir()
    fd = os.open(p, os.O_CREAT | os.O_RDWR, 0o600)
    os.close(fd)  # existing empty file: user_version 0 => migrates to current
    s = SqliteOAuthStore(p)
    await s.put_client(client())
    s2 = SqliteOAuthStore(p)  # reopen: no re-migration, data kept
    assert await s2.get_client("c1") == client()


async def test_newer_schema_refused(tmp_path):
    p = _db(tmp_path)
    await SqliteOAuthStore(p).put_client(client())
    c = sqlite3.connect(p)
    c.execute(f"PRAGMA user_version={SCHEMA_VERSION + 1}")
    c.close()
    with pytest.raises(OAuthStoreError):
        await SqliteOAuthStore(p).get_client("c1")


async def test_corrupt_db_raises_store_error(tmp_path):
    p = _db(tmp_path)
    p.parent.mkdir()
    fd = os.open(p, os.O_CREAT | os.O_WRONLY, 0o600)
    os.write(fd, b"this is definitely not a sqlite database" * 100)
    os.close(fd)
    with pytest.raises(OAuthStoreError):
        await SqliteOAuthStore(p).get_client("c1")
    with pytest.raises(OAuthStoreError):
        await SqliteOAuthStore(p).take_code(h("x"), T0)


async def test_corrupt_row_raises_store_error(tmp_path):
    p = _db(tmp_path)
    s = SqliteOAuthStore(p)
    await s.put_client(client())
    c = sqlite3.connect(p)
    c.execute("UPDATE clients SET data='{not json'")
    c.commit()
    c.close()
    with pytest.raises(OAuthStoreError):
        await s.get_client("c1")


async def test_cross_connection_visibility(tmp_path):
    a, b = SqliteOAuthStore(_db(tmp_path)), SqliteOAuthStore(_db(tmp_path))
    await a.put_code(code())
    assert (await b.take_code(h("code1"), T0)).code is not None
    assert (await a.take_code(h("code1"), T0)).reused is True
    await a.revoke_all("panic", T0)  # no grants: no-op
    await seed_session(a)
    await b.revoke_all("panic", T0)
    assert await a.lookup_access(h("a-g1"), T0) is None


async def test_no_plaintext_secret_columns(tmp_path):
    s = SqliteOAuthStore(_db(tmp_path))
    await s.put_token(tok("super-secret-token"))
    raw = b"".join(p.read_bytes() for p in _db(tmp_path).parent.glob("oauth.db*"))
    assert b"super-secret-token" not in raw


async def test_many_store_instances_concurrent_take_code(tmp_path):
    """Separate instances = separate connections (as server + CLI would be)."""
    stores = [SqliteOAuthStore(_db(tmp_path)) for _ in range(8)]
    await stores[0].put_code(code())
    rs = await asyncio.gather(*(stores[i % 8].take_code(h("code1"), T0) for i in range(40)))
    assert sum(r.code is not None and not r.reused for r in rs) == 1


# ---- multi-process races ----
def _proc_take(path: str, q) -> None:
    async def go():
        r = await SqliteOAuthStore(path).take_code(h("code1"), T0)
        return "win" if r.code is not None and not r.reused else "reused" if r.reused else "none"
    q.put(asyncio.run(go()))


def _proc_rotate(path: str, n: int, q) -> None:
    async def go():
        return (await rotate(SqliteOAuthStore(path), "r-g1", f"p{n}", grace=0)).outcome
    q.put(asyncio.run(go()))


def _proc_claim(path: str, q) -> None:
    q.put(asyncio.run(SqliteOAuthStore(path).claim_totp_step(777)))


def _race(target, tmp_path, *extra, n=6):
    ctx = mp.get_context("spawn")
    q = ctx.Queue()
    ps = [ctx.Process(target=target, args=(str(_db(tmp_path)), *(e(i) for e in extra), q)) for i in range(n)]
    for p in ps:
        p.start()
    res = [q.get(timeout=60) for _ in ps]
    for p in ps:
        p.join(30)
    return res


async def test_multiprocess_take_code_single_use(tmp_path):
    s = SqliteOAuthStore(_db(tmp_path))
    await s.put_code(code())
    res = await asyncio.to_thread(_race, _proc_take, tmp_path)
    assert res.count("win") == 1 and res.count("reused") == 5


async def test_multiprocess_refresh_rotation_single_winner(tmp_path):
    s = SqliteOAuthStore(_db(tmp_path))
    await seed_session(s)
    res = await asyncio.to_thread(_race, _proc_rotate, tmp_path, lambda i: i)
    assert res.count("ok") == 1 and "reuse" in res, res
    assert (await s.get_grant("g1")).revoke_reason == "reuse"


async def test_multiprocess_totp_step_claim_single_winner(tmp_path):
    await SqliteOAuthStore(_db(tmp_path)).claim_totp_step(1)
    res = await asyncio.to_thread(_race, _proc_claim, tmp_path)
    assert res.count(True) == 1


async def test_rotate_rolls_back_on_bad_successor(tmp_path):
    s = SqliteOAuthStore(_db(tmp_path))
    await seed_session(s)
    with pytest.raises((ValueError, OAuthStoreError)):
        await s.rotate_refresh(h("r-g1"), tok("a2", gid="other"), tok("r2", "refresh", "other"), T0, 0)
    assert (await rotate(s, "r-g1", "3")).outcome == "ok"  # presented token was NOT consumed by the failed attempt



# ---------------- schema v2 migration (consent removed) ----------------
async def test_migrate_v1_to_v2_drops_consent_keeps_grants_and_clients(tmp_path):
    import json

    from csb.adapters.oauth_store_sqlite import _migrate_1

    path = _db(tmp_path)
    path.parent.mkdir(parents=True)
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    os.close(fd)
    c = sqlite3.connect(path)
    _migrate_1(c)
    c.execute("PRAGMA user_version=1")
    old_client = {"client_id": "c1", "client_name": "Claude", "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"], "kind": "dcr",
                  "registered_at": "2026-01-01T00:00:00.000000Z", "last_used_at": None, "consented": True}
    c.execute("INSERT INTO clients VALUES('c1','dcr','2026-01-01T00:00:00.000000Z',NULL,?)", (json.dumps(old_client),))
    c.execute("INSERT INTO txns VALUES('t1','2999-01-01T00:00:00.000000Z','pending','{}')")
    c.commit()
    c.close()
    s = SqliteOAuthStore(path)
    got = await s.get_client("c1")
    assert got is not None and got.client_name == "Claude" and not hasattr(got, "consented")
    assert await s.get_txn("t1", T0) is None  # pending (consent-era) txns are discarded
    c = sqlite3.connect(path)
    assert c.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION == 2
    assert "consent" not in [r[1] for r in c.execute("PRAGMA table_info(txns)")]
    c.close()
    await seed_session(s, "g9", "c1")
    assert (await s.revoke_all("idle", T0)) == 1  # revoke-all with the new reasons works on a migrated db
