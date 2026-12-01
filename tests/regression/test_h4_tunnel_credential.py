"""H4/H14 (WP-D): panic destroys the credential copy; rotation via API / cert.pem; doctor findings; tmpfs lifecycle."""
from __future__ import annotations

import base64
import json
import os
import stat
from pathlib import Path

import httpx
import pytest

from csb.adapters.cf_api import CloudflareApiClient
from csb.adapters.cloudflared import CloudflaredController
from csb.adapters.tunnel_probe import credential_findings
from csb.application.tunnel_admin import MANUAL_STEPS, TunnelRotator
from csb.errors import BridgeLockedError, ConfigError, TunnelError, UserAbortError
from tests.fakes.ports import FakeAuditSink, FakeClock, FakeConfigStore
from tests.fakes.samples import sample_config
from tests.unit.application.world import make_world

CRED = json.dumps({"AccountTag": "a", "TunnelSecret": "c2VjcmV0", "TunnelID": "t1"}).encode()


# ---- panic -------------------------------------------------------------------------------------------------------
def _panic_world(tmp_path, **kw):
    w = make_world(tmp_path)
    cred = tmp_path / "cred.json"
    cred.write_bytes(CRED)
    calls: list[str] = []
    w.panic._destroy_cred = lambda: (calls.append("cred"), cred.unlink())
    w.panic._destroy_tickets = lambda: calls.append("tickets")
    w.panic._stop_agent = lambda: calls.append("agent")
    w.panic._lock_vault = lambda r: calls.append(f"lock:{r}")
    return w, cred, calls


async def test_h4_panic_deletes_credential_and_blocks_on(tmp_path):
    w, cred, calls = _panic_world(tmp_path)
    rep = await w.panic.trigger()
    assert not cred.exists() and rep.tunnel_credential_destroyed
    assert w.tunnel.running is False  # cloudflared stopped, not just ingress disabled
    assert w.store.read_state()["tunnel_credential_destroyed"] is True
    assert any("rotate-credential" in s for s in rep.revocation_steps)
    assert calls == ["cred", "tickets", "agent", "lock:panic"]


async def test_h1_panic_destroys_ticket_keys(tmp_path):
    w, _, calls = _panic_world(tmp_path)
    await w.panic.trigger()
    assert "tickets" in calls and "lock:panic" in calls


async def test_h4_panic_keep_flag(tmp_path):
    w, cred, _ = _panic_world(tmp_path)
    rep = await w.panic.trigger(keep_tunnel_credential=True)
    assert cred.exists() and not rep.tunnel_credential_destroyed
    assert "tunnel_credential_destroyed" not in w.store.read_state()


async def test_h4_panic_survives_credential_delete_failure(tmp_path):
    w, _, calls = _panic_world(tmp_path)

    def boom():
        raise OSError("ro")
    w.panic._destroy_cred = boom
    rep = await w.panic.trigger()
    assert any("credential" in x for x in rep.warnings) and not rep.tunnel_credential_destroyed
    assert "lock:panic" in calls and w.store.read_state()["panic_locked"]


# ---- rotation ----------------------------------------------------------------------------------------------------
class FakeApi:
    def __init__(self):
        self.calls: list[tuple] = []

    async def find_tunnel(self, name):
        self.calls.append(("find", name))
        return "acct", "tid"

    async def rotate_tunnel_secret(self, tid, b64):
        self.calls.append(("rotate", tid, b64))

    async def cut_connections(self, tid):
        self.calls.append(("cut", tid))


class FakeCert:
    def __init__(self):
        self.calls: list[tuple] = []

    async def create_with_cert(self, name, cert):
        self.calls.append(("create", name))
        return "tid2", CRED

    async def route_dns_overwrite(self, name, host, cert):
        self.calls.append(("route", name, host))

    async def delete_tunnel(self, name, cert):
        self.calls.append(("delete", name))


class FakeVault:
    def __init__(self, unlocked=True):
        self.unlocked, self.put_calls = unlocked, []

    def put(self, name, secret):
        self.put_calls.append((name, secret))


def _rotator(tmp_path, *, vault=None, cert_ops=None, state=None, store_cls=FakeConfigStore):
    cfg = sample_config()
    cfg = cfg.model_copy(update={"tunnel": cfg.tunnel.model_copy(update={"name": "csbtun"})})
    store = store_cls(cfg, tmp_path)
    store.write_state(state or {"enabled": False, "panic_locked": True, "tunnel_credential_destroyed": True})
    from tests.fakes.ports import FakeTunnelController
    tunnel, audit = FakeTunnelController(), FakeAuditSink(FakeClock())
    path = tmp_path / "run" / "cred.json"
    rot = TunnelRotator(cfg=cfg, store=store, audit=audit, clock=FakeClock(), tunnel=tunnel, cert_ops=cert_ops,
                        vault=vault, credentials_file=None if vault else path)
    return rot, store, audit, tunnel, path


async def test_h4_rotate_api(tmp_path):
    rot, store, audit, _, path = _rotator(tmp_path)
    api = FakeApi()
    rep = await rot.rotate(method="auto", api=api, cert=None, confirm=lambda _: True)
    assert rep.method == "api" and [c[0] for c in api.calls] == ["find", "rotate", "cut"]
    secret = base64.b64decode(api.calls[1][2])
    assert len(secret) >= 32  # Cloudflare: tunnel_secret must be >= 32 bytes, base64
    got = json.loads(path.read_text())
    assert got == {"AccountTag": "acct", "TunnelSecret": api.calls[1][2], "TunnelID": "tid"}
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert "tunnel_credential_destroyed" not in store.read_state()
    assert store.read_state()["panic_locked"] is True  # rotate does not lift the panic lock
    rec = audit.records[-1]
    assert rec.event_type == "TunnelCredentialRotated" and api.calls[1][2] not in json.dumps(rec.payload)


async def test_h4_rotate_api_into_vault_and_locked(tmp_path):
    v = FakeVault()
    rot, *_ = _rotator(tmp_path, vault=v)
    await rot.rotate(method="api", api=FakeApi(), cert=None, confirm=lambda _: True)
    assert v.put_calls and v.put_calls[0][0] == "tunnel_credential"
    rot2, *_ = _rotator(tmp_path, vault=FakeVault(unlocked=False))
    api = FakeApi()
    with pytest.raises(BridgeLockedError):
        await rot2.rotate(method="api", api=api, cert=None, confirm=lambda _: True)
    assert api.calls == []  # preflight before the irreversible PATCH


async def test_h4_rotate_cert_fallback(tmp_path):
    cert = tmp_path / "cert.pem"
    cert.write_text("x")
    ops = FakeCert()
    rot, store, audit, tunnel, path = _rotator(tmp_path, cert_ops=ops, state={"enabled": True, "panic_locked": False})
    rep = await rot.rotate(method="auto", api=None, cert=cert, confirm=lambda _: True)
    assert rep.method == "cert" and rep.tunnel.startswith("csbtun-")
    assert [c[0] for c in ops.calls] == ["create", "route", "delete"] and ops.calls[2][1] == "csbtun"
    assert store.load().tunnel.name == rep.tunnel and rep.restarted and tunnel.ingress
    assert path.read_bytes() == CRED


async def test_h4_rotate_errors_and_abort(tmp_path):
    rot, *_ = _rotator(tmp_path)
    with pytest.raises(TunnelError, match=MANUAL_STEPS[:20]):
        await rot.rotate(method="auto", api=None, cert=tmp_path / "missing.pem", confirm=lambda _: True)
    with pytest.raises(ConfigError):
        await rot.rotate(method="api", api=None, cert=None, confirm=lambda _: True)
    api = FakeApi()
    with pytest.raises(UserAbortError):
        await rot.rotate(method="api", api=api, cert=None, confirm=lambda _: False)
    assert api.calls == []


async def test_h4_cf_api_rotate_requests():
    seen: list[tuple[str, str, object]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content) if req.content else None
        seen.append((req.method, req.url.path.removeprefix("/client/v4"), body))
        res = [{"id": "tid", "name": "csbtun"}] if req.method == "GET" else {}
        return httpx.Response(200, json={"success": True, "errors": [], "result": res})

    api = CloudflareApiClient("tok", "acct", dry_run=False,
                              client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    assert await api.find_tunnel("csbtun") == ("acct", "tid")
    await api.rotate_tunnel_secret("tid", "QUJD")
    await api.cut_connections("tid")
    assert seen[1:] == [("PATCH", "/accounts/acct/cfd_tunnel/tid", {"tunnel_secret": "QUJD"}),
                        ("DELETE", "/accounts/acct/cfd_tunnel/tid/connections", None)]


async def test_h4_cf_api_dry_run_sends_nothing():
    sent: list[str] = []
    api = CloudflareApiClient("tok", "acct", client=httpx.AsyncClient(transport=httpx.MockTransport(
        lambda r: (sent.append(r.method), httpx.Response(200, json={"success": True, "result": {}}))[1])))
    await api.rotate_tunnel_secret("tid", "QUJD")
    await api.cut_connections("tid")
    assert sent == [] and len(api.planned) == 2


# ---- doctor ------------------------------------------------------------------------------------------------------
def test_h4_doctor_extra_copies_and_cert(tmp_path):
    own = tmp_path / "run" / "cred.json"
    own.parent.mkdir()
    own.write_bytes(CRED)
    own.chmod(0o600)
    d = tmp_path / "home" / ".cloudflared"
    d.mkdir(parents=True)
    (d / "t1.json").write_bytes(CRED)
    (d / "cert.pem").write_text("pem")
    (d / "other.json").write_text("{}")  # not a credential
    f = credential_findings(credentials_file=own, dirs=[d, tmp_path / "absent"], running_as_root=True)
    msgs = [x.message for x in f]
    assert [x.level for x in f] == ["WARN", "WARN"] and any("cert.pem" in m for m in msgs)
    assert any("t1.json" in m for m in msgs) and not any("other.json" in m for m in msgs)
    own.chmod(0o644)
    assert credential_findings(credentials_file=own, dirs=[])[0].level == "FAIL"
    assert "TunnelSecret" not in "".join(msgs)


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads everything")
def test_h4_doctor_unreadable_dir_is_skip(tmp_path):
    d = tmp_path / ".cloudflared"
    d.mkdir()
    d.chmod(0)
    try:
        assert credential_findings(credentials_file=None, dirs=[d])[0].level == "SKIP"
    finally:
        d.chmod(0o700)


# ---- H14 tmpfs lifecycle -----------------------------------------------------------------------------------------
async def test_h14_tunnel_credential_tmpfs_lifecycle(tmp_path):
    run = tmp_path / "rt" / "csb"
    cred = run / "tunnel-credentials.json"
    state = tmp_path / "st"
    state.mkdir()
    locked = [False]

    def source() -> bytes:
        if locked[0]:
            raise BridgeLockedError("locked")
        return CRED

    async def runner(argv):
        return 0, "cloudflared version 2026.11.2", ""

    c = CloudflaredController(bin="/bin/sleep", tunnel_name="t", credentials_file=cred, state_dir=state,
                              render=lambda e: "x", runner=runner, credential_source=source)
    assert not cred.exists()  # OFF/boot: nothing on disk
    # start() spawns `/bin/sleep tunnel ...` which exits at once; we only assert the file lifecycle around it
    with pytest.raises(TunnelError):
        await c.start()
    assert not cred.exists()  # removed again when the process dies
    cred.parent.mkdir(parents=True, exist_ok=True)
    cred.write_bytes(CRED)
    await c.disable_ingress("h")  # off / idle
    assert not cred.exists()
    cred.write_bytes(CRED)
    assert c.destroy_credential() and not cred.exists()  # panic
    locked[0] = True
    with pytest.raises(BridgeLockedError):
        await c.start()
    assert not cred.exists()


def test_h14_materialize_perms(tmp_path):
    cred = tmp_path / "rt" / "csb" / "tunnel-credentials.json"
    c = CloudflaredController(bin="x", tunnel_name="t", credentials_file=cred, state_dir=tmp_path,
                              render=lambda e: "", credential_source=lambda: CRED)
    c._materialize()  # noqa: SLF001
    assert stat.S_IMODE(cred.stat().st_mode) == 0o600 and stat.S_IMODE(cred.parent.stat().st_mode) == 0o700
    assert cred.read_bytes() == CRED
