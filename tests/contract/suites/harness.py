"""Builders of (fake | real) implementations for the contract suites.

Real adapters are imported from csb.adapters.<module> with their REAL class names and constructor signatures
(docs/INTEGRATION-NOTES.md lists them). clock/event_bus (WP5) are looked up by candidate name until WP5 lands.
A missing module/binary => fail under CSB_REQUIRE_ALL=1.
"""
from __future__ import annotations

import importlib
import inspect
import json
import os
import sys
import textwrap
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from tests.conftest import not_applicable, require, require_bin
from tests.fakes import (
    FakeAccessVerifier,
    FakeApprovalChannel,
    FakeAuditSink,
    FakeClock,
    FakeCloudflareApi,
    FakeConfigStore,
    FakeEventBus,
    FakeProcessSupervisor,
    FakeServiceUserManager,
    FakeTunnelController,
)
from tests.fakes.idp import FakeIdp
from tests.fakes.samples import AUDIENCE, EMAIL, ISSUER, sample_config


def load_class(module: str, *names: str) -> type:
    try:
        mod = importlib.import_module(f"csb.adapters.{module}" if "." not in module else module)
    except ImportError as e:
        require(False, f"adapter module {module} not importable ({e})")
    for n in names:
        if hasattr(mod, n):
            return getattr(mod, n)
    pytest.fail(f"{mod.__name__} defines none of {names}", pytrace=False)


def build(cls: type, **pool: Any) -> Any:
    """Instantiate cls passing only the ctor params it declares (by name) from pool."""
    sig = inspect.signature(cls)
    kw = {k: pool[k] for k in sig.parameters if k in pool}
    missing = [k for k, p in sig.parameters.items()
               if p.default is p.empty and k not in kw and p.kind in (p.POSITIONAL_OR_KEYWORD, p.KEYWORD_ONLY)]
    if missing:
        pytest.fail(f"{cls.__name__} requires ctor args not in contract-test pool: {missing}; pool={sorted(pool)}",
                    pytrace=False)
    return cls(**kw)


# ---------- clock / bus ----------
def clock(kind: str) -> Any:
    return FakeClock() if kind == "fake" else build(load_class("clock", "SystemClock", "RealClock", "Clock"))


def bus(kind: str) -> Any:
    return FakeEventBus() if kind == "fake" else build(
        load_class("event_bus", "InProcessEventBus", "InMemoryEventBus", "AsyncEventBus", "EventBus"))


# ---------- service user manager ----------
def service_user(kind: str, confirm_answer: bool) -> SimpleNamespace:
    """`name` does not exist; `create` must be confirmed. real: only the declined path is executed (no privileges needed)."""
    seen: list[str] = []

    async def confirm(plan: str) -> bool:
        seen.append(plan)
        return confirm_answer
    name = "csb-contract-nonexistent"
    if kind == "fake":
        return SimpleNamespace(port=FakeServiceUserManager(confirm), name=name, seen=seen, can_create=True)
    return SimpleNamespace(port=load_class("service_user", "OsServiceUserManager")(confirm, platform="linux"),
                           name=name, seen=seen, can_create=False)


# ---------- approval channel ----------
def approval(kind: str, tmp: Path) -> SimpleNamespace:
    clk = FakeClock()
    if kind == "fake":
        ch = FakeApprovalChannel("fake", clk)
        return SimpleNamespace(port=ch, clock=clk, decide=ch.decide, name="fake")
    cls = load_class("approval_oob", "CliApprovalChannel")
    ch = cls(tmp, clk)
    dec = getattr(ch, "decide", None)
    require(dec, "approval_oob channel must expose async decide(approval_id, verdict, approver) test seam")
    return SimpleNamespace(port=ch, clock=clk, decide=dec, name=ch.name)


# ---------- audit ----------
def audit(kind: str, tmp: Path) -> SimpleNamespace:
    clk = FakeClock()
    if kind == "fake":
        s = FakeAuditSink(clk)
        return SimpleNamespace(port=s, tamper=s.tamper)
    p = tmp / "audit.jsonl"
    cls = load_class("audit_file", "FileAuditSink")
    s = cls(p, redact_patterns=(), max_arg_chars=2000, fsync=False)

    def tamper() -> None:
        lines = p.read_text().splitlines()
        rec = json.loads(lines[0])
        rec["payload"] = {**rec.get("payload", {}), "tampered": True}
        lines[0] = json.dumps(rec, sort_keys=True, separators=(",", ":"))
        p.write_text("\n".join(lines) + "\n")
    return SimpleNamespace(port=s, tamper=tamper)


# ---------- tunnel ----------
FAKE_CLOUDFLARED = textwrap.dedent("""\
    #!/bin/sh
    case "$1" in --version|version) echo "cloudflared version 2099.1.0 (built test)"; exit 0;; esac
    exec sleep 300
    """)


def tunnel(kind: str, tmp: Path) -> Any:
    if kind == "fake":
        return FakeTunnelController()
    cfg = sample_config()
    if kind == "none":
        return load_class("tunnel_none", "NoneTunnelController")(cfg.server.port)
    binp = tmp / "cloudflared"
    binp.write_text(FAKE_CLOUDFLARED)
    binp.chmod(0o755)
    from csb.config.schema import TunnelCfg
    tcfg = TunnelCfg(provider="cloudflare", hostname="csb.example.com", name="my-tunnel", bin=str(binp))
    cfg = sample_config(tunnel=tcfg)
    from csb.config.generators import cloudflared as cf_gen
    from csb.config.loader import config_hash
    cls = load_class("cloudflared", "CloudflaredController")
    return cls(bin=tcfg.bin, tunnel_name="my-tunnel", credentials_file=None, state_dir=tmp,
               render=lambda enabled: cf_gen.render(cfg, config_hash(cfg), enabled=enabled))


# ---------- verifier ----------
def verifier(kind: str, tmp: Path, request: pytest.FixtureRequest) -> SimpleNamespace:
    idp = FakeIdp()
    if kind == "fake":
        v = FakeAccessVerifier(idp, AUDIENCE, ISSUER, (EMAIL,))
        return SimpleNamespace(port=v, idp=idp, break_jwks=lambda: setattr(v, "jwks_down", True), cleanup=lambda: None)
    srv = idp.serve()
    request.addfinalizer(srv.close)
    from csb.config.schema import AuthCfg
    auth = AuthCfg(provider="oidc_jwt", allowed_emails=(EMAIL,), audience=AUDIENCE, issuer=ISSUER, jwks_url=srv.url,
                   leeway_s=0, jwks_cache_ttl_s=60)
    sample_config(auth=auth)
    cls = load_class("jwks_verifier", "OidcJwtVerifier")
    client = httpx.AsyncClient()
    v = cls(auth, client)
    return SimpleNamespace(port=v, idp=idp, break_jwks=lambda: setattr(idp, "up", False))


# ---------- config store ----------
def config_store(kind: str, tmp: Path) -> SimpleNamespace:
    cfg = sample_config()
    if kind == "fake":
        s = FakeConfigStore(cfg, tmp)
        return SimpleNamespace(port=s, cfg=cfg, make_insecure=lambda: setattr(s, "insecure", True))
    cls = load_class("csb.config.store", "TomlConfigStore")
    path = tmp / "cfg" / "config.toml"
    s = cls(path, tmp / "state")
    s.save(cfg)

    def insecure() -> None:
        os.chmod(s.path(), 0o666)
    return SimpleNamespace(port=s, cfg=cfg, make_insecure=insecure)


# ---------- supervisor ----------
def supervisor(kind: str, tmp: Path) -> SimpleNamespace:
    unit = "[Service]\nExecStart=/bin/sleep 300\n"
    if kind == "fake":
        return SimpleNamespace(port=FakeProcessSupervisor(tmp), unit=unit)
    if kind == "systemd_user":
        if sys.platform != "linux":
            not_applicable("systemd_user supervisor is Linux-only")
        require_bin("systemctl")
        require(subprocess_ok(["systemctl", "--user", "show-environment"]), "systemd --user session unavailable")
    if kind == "launchd":
        if sys.platform != "darwin":
            not_applicable("launchd supervisor is macOS-only")
        unit = ('<?xml version="1.0"?><plist version="1.0"><dict><key>Label</key><string>csb.test</string>'
                '<key>ProgramArguments</key><array><string>/bin/sleep</string><string>300</string></array>'
                "</dict></plist>")
    if kind == "foreground":
        port = load_class("process_supervisor", "ForegroundSupervisor")(tmp)
    elif kind == "systemd_user":
        port = load_class("process_supervisor", "SystemdUserSupervisor")(unit_dir=tmp)
    else:
        port = load_class("process_supervisor", "LaunchdSupervisor")(agents_dir=tmp)
    return SimpleNamespace(port=port, unit=unit)


def subprocess_ok(cmd: list[str]) -> bool:
    import subprocess
    return subprocess.run(cmd, capture_output=True, check=False).returncode == 0


# ---------- cloudflare api ----------
def cloudflare_api(kind: str) -> Any:
    if kind == "fake":
        return FakeCloudflareApi()
    store: dict[str, Any] = {}

    def handler(req: httpx.Request) -> httpx.Response:  # minimal stateful Cloudflare v4 mock
        key = req.url.path
        if req.method in ("POST", "PUT", "PATCH"):
            body = json.loads(req.content or b"{}")
            obj = {"id": "id-" + str(abs(hash(key)) % 10**6), "aud": "AUD123", **body}
            store[key] = obj
            return httpx.Response(200, json={"success": True, "errors": [], "result": obj})
        if req.method == "DELETE":
            return httpx.Response(200, json={"success": True, "errors": [], "result": {}})
        return httpx.Response(200, json={"success": True, "errors": [], "result": list(store.values())})
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    cls = load_class("cf_api", "CloudflareApiClient")
    return cls("test-token", "acc", dry_run=False, client=client)
