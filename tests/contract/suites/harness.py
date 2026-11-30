"""Builders of (fake | real) implementations for the contract suites.

Real adapters are imported from csb.adapters.<module> (names per docs/STUDY.md §15). Class names/ctor args are
discovered: first existing candidate class name; ctor kwargs filled by parameter name from a pool, so adapters
only need to accept (a subset of) these well-known names. A missing module/binary => fail under CSB_REQUIRE_ALL=1.
"""
from __future__ import annotations

import importlib
import inspect
import json
import os
import stat
import sys
import textwrap
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from tests.conftest import not_applicable, require, require_bin
from tests.fakes import (
    FakeAccessVerifier, FakeApprovalChannel, FakeAuditSink, FakeClock, FakeCloudflareApi, FakeConfigStore,
    FakeEventBus, FakeNotifier, FakeProcessSupervisor, FakeSshExecutor, FakeTargetInstaller,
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


# ---------- ssh executor / target installer ----------
def _ssh_cfg(sshd: Any, tmp: Path) -> Any:
    from csb.config.schema import AliasCfg, SshCfg
    al = dict(host=sshd.host, user="deploy", port=sshd.port)
    return sample_config(
        ssh=SshCfg(key_path=str(sshd.key_path), known_hosts_path=str(sshd.known_hosts), connect_timeout_s=5),
        aliases={"web-1": AliasCfg(host_key_fingerprint=sshd.fingerprint, **al),
                 "web-badkey": AliasCfg(host_key_fingerprint="SHA256:" + "A" * 43, **al)})


def ssh(kind: str, request: pytest.FixtureRequest, tmp: Path) -> SimpleNamespace:
    if kind == "fake":
        return SimpleNamespace(port=FakeSshExecutor(), ok="web-1", badkey="web-badkey", unknown="ghost", gate=True)
    require_bin("ssh")
    sshd = request.getfixturevalue("sshd_target")
    cfg = _ssh_cfg(sshd, tmp)
    cls = load_class("ssh_openssh", "OpenSshExecutor", "OpenSSHExecutor", "SshExecutor")
    port = build(cls, cfg=cfg, config=cfg, ssh_cfg=cfg.ssh, aliases=cfg.aliases, tmp_dir=tmp, state_dir=tmp,
                 ssh_config_path=tmp / "ssh_config", known_hosts_path=Path(sshd.known_hosts),
                 key_path=Path(sshd.key_path))
    return SimpleNamespace(port=port, ok="web-1", badkey="web-badkey", unknown="ghost", gate=True)


def installer(kind: str, request: pytest.FixtureRequest, tmp: Path) -> SimpleNamespace:
    if kind == "fake":
        return SimpleNamespace(port=FakeTargetInstaller(), alias="web-1", via="admin-ssh")
    require_bin("ssh")
    sshd = request.getfixturevalue("sshd_target")
    cfg = _ssh_cfg(sshd, tmp)
    cls = load_class("target_installer", "SshTargetInstaller", "TargetInstaller", "OpenSshTargetInstaller")
    port = build(cls, cfg=cfg, config=cfg, aliases=cfg.aliases, tmp_dir=tmp, state_dir=tmp,
                 known_hosts_path=Path(sshd.known_hosts), key_path=Path(sshd.key_path))
    return SimpleNamespace(port=port, alias="web-1", via="web-1")


# ---------- approval channel ----------
def approval(kind: str, tmp: Path) -> SimpleNamespace:
    clk = FakeClock()
    if kind == "fake":
        ch = FakeApprovalChannel("fake", clk)
        return SimpleNamespace(port=ch, clock=clk, decide=ch.decide, name="fake")
    cls = load_class("approval_oob", "OobApprovalChannel", "CliApprovalChannel", "OobApproval")
    ch = build(cls, clock=clk, state_dir=tmp, pending_path=tmp / "pending.json", control_socket_path=tmp / "c.sock")
    dec = getattr(ch, "decide", None)
    require(dec, "approval_oob channel must expose async decide(approval_id, verdict, approver) test seam")
    return SimpleNamespace(port=ch, clock=clk, decide=dec, name=ch.name)


# ---------- audit ----------
def audit(kind: str, tmp: Path) -> SimpleNamespace:
    clk = FakeClock()
    if kind == "fake":
        s = FakeAuditSink(clk)
        return SimpleNamespace(port=s, tamper=s.tamper)
    from csb.config.schema import AuditCfg
    p = tmp / "audit.jsonl"
    cls = load_class("audit_file", "FileAuditSink", "AuditFile", "JsonlAuditSink")
    s = build(cls, path=p, cfg=AuditCfg(path=str(p), fsync=False), audit_cfg=AuditCfg(path=str(p), fsync=False),
              clock=clk, fsync=False, redact_patterns=(), max_arg_chars=2000)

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
        cls = load_class("tunnel_none", "NoneTunnelController", "NoTunnel", "TunnelNone", "NoneTunnel")
        return build(cls, cfg=cfg, config=cfg, tunnel_cfg=cfg.tunnel, state_dir=tmp)
    binp = tmp / "cloudflared"
    binp.write_text(FAKE_CLOUDFLARED)
    binp.chmod(0o755)
    from csb.config.schema import TunnelCfg
    tcfg = TunnelCfg(provider="cloudflare", hostname="csb.example.com", name="my-tunnel", bin=str(binp))
    cfg = sample_config(tunnel=tcfg)
    cls = load_class("cloudflared", "CloudflaredTunnel", "CloudflaredController", "CloudflaredTunnelController")
    return build(cls, cfg=cfg, config=cfg, tunnel_cfg=tcfg, state_dir=tmp, ingress_path=tmp / "cloudflared.yml")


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
    cfg = sample_config(auth=auth)
    cls = load_class("jwks_verifier", "OidcJwtVerifier", "OidcJwtAccessVerifier", "JwksVerifier")
    v = build(cls, cfg=cfg, config=cfg, auth_cfg=auth, auth=auth)
    return SimpleNamespace(port=v, idp=idp, break_jwks=lambda: setattr(idp, "up", False))


# ---------- config store ----------
def config_store(kind: str, tmp: Path) -> SimpleNamespace:
    cfg = sample_config()
    if kind == "fake":
        s = FakeConfigStore(cfg, tmp)
        return SimpleNamespace(port=s, cfg=cfg, make_insecure=lambda: setattr(s, "insecure", True))
    cls = load_class("csb.config.store", "TomlConfigStore", "FileConfigStore", "ConfigStore")
    path = tmp / "cfg" / "config.toml"
    s = build(cls, path=path, config_path=path, state_dir=tmp / "state")
    s.save(cfg)

    def insecure() -> None:
        os.chmod(s.path(), 0o666)
    return SimpleNamespace(port=s, cfg=cfg, make_insecure=insecure)


# ---------- notifier ----------
def notifier(kind: str) -> SimpleNamespace:
    if kind == "fake":
        n = FakeNotifier()
        return SimpleNamespace(port=n, sent=lambda: len(n.sent), text=lambda: " ".join(f"{x.title} {x.body}" for x in n.sent))
    seen: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return httpx.Response(200, json={"ok": True})
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    from csb.config.schema import NtfyCfg, TelegramCfg, WebhookCfg
    cfgs = {"ntfy": ("notify_ntfy", ("NtfyNotifier",), NtfyCfg(topic="t-unused")),
            "webhook": ("notify_webhook", ("WebhookNotifier",), WebhookCfg(url="https://hooks.example.com/x")),
            "telegram": ("notify_telegram", ("TelegramNotifier",), TelegramCfg(bot_token_file="/nonexistent", chat_id="1"))}
    mod, names, c = cfgs[kind]
    n = build(load_class(mod, *names), cfg=c, config=c, client=client, http_client=client, http=client,
              ntfy_cfg=c, webhook_cfg=c, telegram_cfg=c, token="test-token", secret=b"k", topic="t-unused")
    return SimpleNamespace(port=n, sent=lambda: len(seen),
                           text=lambda: " ".join(r.content.decode(errors="ignore") + str(r.url) for r in seen))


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
    names = {"foreground": ("ForegroundSupervisor",), "systemd_user": ("SystemdUserSupervisor",),
             "launchd": ("LaunchdSupervisor",)}
    cls = load_class("process_supervisor", *names[kind])
    return SimpleNamespace(port=build(cls, state_dir=tmp, root=tmp, base_dir=tmp, unit_dir=tmp), unit=unit)


def subprocess_ok(cmd: list[str]) -> bool:
    import subprocess
    return subprocess.run(cmd, capture_output=True).returncode == 0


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
    cls = load_class("cf_api", "CloudflareApiClient", "CfApi", "HttpCloudflareApi")
    return build(cls, client=client, http_client=client, token="test-token", account_id="acc", api_token="test-token")
