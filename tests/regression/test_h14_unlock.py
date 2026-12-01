"""H14 regression: UnlockService, rate limit, lock triggers, control socket, fakes' consumers."""
from __future__ import annotations

import asyncio
import json

import pytest

from csb.adapters.control_socket import (
    ControlSocketServer,
    control_request,
    unlock_ops,
    unlock_request,
)
from csb.application.unlock import UnlockService
from csb.config.schema import VaultCfg
from csb.errors import BridgeLockedError, SshError, UnlockFailedError
from csb.events import BridgeLocked, BridgeUnlocked, UnlockFailed
from tests.fakes.ports import FakeClock, FakeEventBus
from tests.fakes.secret_vault import FakeSecretVault
from tests.fakes.ssh_agent import FakeSshAgent

PW = "correct horse battery 42!"
KEY = b"-----PRIVATE-----"


def mk(**cfg):
    bus, clock = FakeEventBus(), FakeClock()
    v = FakeSecretVault(PW, secrets={"ssh_key": KEY}, emit=lambda e: bus.published.append(e))
    agent, creds = FakeSshAgent(), []
    svc = UnlockService(v, agent, bus, clock, VaultCfg(**cfg), idle_minutes=2, lock_hooks=[lambda: creds.append("rm")])
    return svc, v, agent, bus, clock, creds


async def bad(svc, n=1):
    for _ in range(n):
        with pytest.raises(UnlockFailedError):
            await svc.unlock("wrong wrong wrong")


def test_h14_unlock_starts_agent_with_idle_lifetime():
    async def go():
        svc, v, agent, bus, *_ = mk()
        assert await svc.unlock(PW, peer_uid=1000) == agent.socket_path
        assert agent.key == KEY and agent.lifetime_s == 120 and v.unlocked
        assert any(isinstance(e, BridgeUnlocked) for e in bus.published)
    asyncio.run(go())


def test_h14_unlock_rate_limit_and_audit():
    async def go():
        svc, v, _agent, bus, clock, _ = mk(unlock_max_failures=2, unlock_lockout_s=60)
        await bad(svc, 2)  # 2nd failure triggers lockout
        fails = [e for e in bus.published if isinstance(e, UnlockFailed)]
        assert len(fails) == 2 and fails[-1].locked_until is not None
        with pytest.raises(UnlockFailedError) as e:  # correct passphrase refused while locked out
            await svc.unlock(PW)
        assert e.value.details["retry_after_s"] >= 59 and not v.unlocked
        clock.advance(61)
        await bad(svc, 2)  # second lockout doubles
        assert svc.retry_after_s() >= 119
        clock.advance(121)
        await svc.unlock(PW)
        assert v.unlocked and svc.retry_after_s() == 0
    asyncio.run(go())


def test_h14_lockout_capped_one_hour():
    async def go():
        svc, _v, _a, _b, clock, _ = mk(unlock_max_failures=1, unlock_lockout_s=60)
        for _ in range(10):
            await bad(svc)
            assert svc.retry_after_s() <= 3600
            clock.advance(3601)
    asyncio.run(go())


def test_h14_unlock_event_no_secret():
    async def go():
        svc, _v, _a, bus, *_ = mk()
        await bad(svc)
        await svc.unlock(PW, peer_uid=7)
        dump = " ".join(repr(e) for e in bus.published)
        assert "wrong wrong" not in dump and PW not in dump and KEY.decode() not in dump
        assert next(e for e in bus.published if isinstance(e, UnlockFailed)).peer_uid is None
    asyncio.run(go())


@pytest.mark.parametrize("reason", ["off", "idle", "panic", "stop", "cli"])
def test_h14_lock_on_off_idle_panic_stop(reason):
    async def go():
        svc, v, agent, bus, _c, creds = mk()
        await svc.unlock(PW)
        svc.lock(reason)
        assert not v.unlocked and agent.socket_path is None and agent.key is None and creds == ["rm"]
        assert [e.reason for e in bus.published if isinstance(e, BridgeLocked)] == [reason]
        svc.lock(reason)  # idempotent
        assert len([e for e in bus.published if isinstance(e, BridgeLocked)]) == 1
    asyncio.run(go())


def test_h14_boot_is_locked_recover_cleans_stale():
    svc, v, agent, _b, _c, creds = mk()
    svc.recover()
    assert not v.unlocked and creds == ["rm"] and agent.stops == 1
    with pytest.raises(BridgeLockedError):
        v.get("ssh_key")


def test_h14_agent_failure_relocks():
    async def go():
        svc, v, agent, *_ = mk()
        agent._fail = True
        with pytest.raises(SshError):
            await svc.unlock(PW)
        assert not v.unlocked
    asyncio.run(go())


def test_h14_status_locked_unlocked():
    async def go():
        svc, *_ = mk()
        assert svc.unlocked is False
        await svc.unlock(PW)
        assert svc.unlocked is True
    asyncio.run(go())


def test_h14_control_socket_peer_uid(tmp_path):
    async def go():
        svc, v, *_ = mk()
        denied = ControlSocketServer(tmp_path / "d.sock", unlock_ops(svc), allowed_uids={999999})
        await denied.start()
        try:
            r = await control_request(tmp_path / "d.sock", "unlock", {"passphrase": PW})
            assert r["error"]["code"] == "access_denied" and not v.unlocked
        finally:
            await denied.stop()
        ok = ControlSocketServer(tmp_path / "o.sock", unlock_ops(svc))
        await ok.start()
        try:
            bad_r = await unlock_request(tmp_path / "o.sock", "wrong wrong wrong")
            assert bad_r["error"]["code"] == "unlock_failed" and "wrong wrong" not in json.dumps(bad_r)
            assert (await unlock_request(tmp_path / "o.sock", PW))["ok"] is True and v.unlocked
            assert (await control_request(tmp_path / "o.sock", "vault_status"))["data"]["unlocked"] is True
            await control_request(tmp_path / "o.sock", "lock")
            assert not v.unlocked
        finally:
            await ok.stop()
    asyncio.run(go())


def test_h14_mint_locked_raises():
    v = FakeSecretVault(secrets={"ticket/web": b"k" * 32})
    with pytest.raises(BridgeLockedError):
        v.get("ticket/web")
    v.unlock(PW if False else "correct horse battery 42!")
    assert v.get("ticket/web") == b"k" * 32
