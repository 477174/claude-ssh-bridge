"""MCP client simulating Claude: runs e2e scenarios against the bridge, prints `SCENARIO <name> PASS|FAIL <detail>`.
Exit 0 iff all selected scenarios pass. Runs in the bridge's network namespace (bridge binds 127.0.0.1 only).
Assumed tool result shape (see docs/contract-requests/WP9.md): JSON text content; errors carry the errors.py `code`."""
import asyncio
import base64
import hashlib
import hmac
import json
import os
import pathlib
import re
import secrets
import struct
import subprocess
import sys
import time
import traceback
import urllib.parse
import urllib.request

import httpx
import ptyrun
from mcp import ClientSession, types
from mcp.client.streamable_http import streamablehttp_client

URL = os.environ.get("CSB_URL", "http://127.0.0.1:8765/mcp")
IDP = os.environ.get("CSB_IDP", "https://fake-access:8080")
CFG = os.environ.get("CSB_CONFIG", "/data/config/csb/config.toml")
REFUSAL_CODES = ("bridge_disabled", "panic_locked")
PROFILE = os.environ.get("CSB_E2E_PROFILE", "oidc")  # oidc | builtin

SCENARIO_NAMES = [
    "read_allowed", "read_needs_approval_by_default", "exec_approved_via_elicitation", "exec_denied",
    "approval_timeout", "replayed_approval_rejected", "alias_outside_allowlist", "forged_or_expired_jwt",
    "egress_mismatch_refused",
    "h1_valid_ticket_runs", "h1_replay_refused", "h1_expired_refused", "h1_forged_refused", "h1_tampered_argv",
    "h1_key_only_attack_refused", "h1_v1_refused",
    "h2_inline_approval_not_granting", "h2_inline_deny_works", "h2_cli_approve_runs", "h2_inline_both_flags_grants",
    "h14_off_kills_agent", "h14_wrong_passphrase_lockout", "h14_reboot_locked_until_on",
    "kill_switch_off", "idle_auto_off", "panic",  # panic last: destroys the key
    "builtin_oauth_dance", "builtin_dcr_open_redirect", "builtin_pkce_plain_rejected", "builtin_code_reuse",
    "builtin_totp_replay", "builtin_refresh_reuse", "builtin_lockout", "builtin_revoke",
    "builtin_h9_pending_cap_429", "builtin_h8_login_refused_unconfirmed",
    "builtin_panic_revokes",  # builtin: last, destroys the key (replaces `panic`)
]
OIDC_ONLY = ["forged_or_expired_jwt", "idle_auto_off", "panic"]  # need the fake IdP / are JWT-specific
BUILTIN_ONLY = [n for n in SCENARIO_NAMES if n.startswith("builtin_")]


def profile_names(profile: str) -> list[str]:
    return [n for n in SCENARIO_NAMES if (n not in BUILTIN_ONLY if profile == "oidc" else n not in OIDC_ONLY)]


BUILTIN_TOK = ""  # access token from the real dance (set in main for the builtin profile)


def token(**q) -> str:
    if PROFILE == "builtin":
        return BUILTIN_TOK
    qs = "&".join(f"{k}={v}" for k, v in q.items())
    return urllib.request.urlopen(f"{IDP}/token?{qs}", timeout=10).read().decode()


def csb(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["setpriv", "--reuid=csb", "--regid=csb", "--init-groups", "csb", "--config", CFG, *args], capture_output=True, text=True, timeout=60, check=False)


PASS = pathlib.Path("/shared/passphrase").read_text().strip()  # test-only vault passphrase (root-only file); never printed (ptyrun scrubs output)
AGENT = "/data/run/csb/agent.sock"   # vault.runtime_dir in config; exists only while ON
CTL = "/data/ctl"
GATE_HOST = "sshd-target"


def as_csb(*cmd: str) -> list[str]:
    return ["setpriv", "--reuid=csb", "--regid=csb", "--init-groups", *cmd]


def csb_pty(*args: str, answers: list[str] | None = None, timeout: float = 120) -> tuple[int, str]:
    """`csb <args>` on a pty (the CLI reads the passphrase from /dev/tty only)."""
    return ptyrun.run_pty(as_csb("csb", "--config", CFG, *args), [PASS] if answers is None else answers, timeout)


def csb_on(*extra: str) -> tuple[int, str]:
    return csb_pty("on", *extra)


async def unlock() -> None:
    rc, out = csb_on()
    assert rc == 0, f"csb on failed rc={rc}: {out[-300:]}"
    await wait_ok()


def agent_up() -> bool:
    return os.path.exists(AGENT)


def agent_count() -> int:
    """ssh-agent processes of the service user, counted inside the bridge container (control request, no shared pid namespace)."""
    if os.path.exists(f"{CTL}/agents.out"):
        os.remove(f"{CTL}/agents.out")
    pathlib.Path(f"{CTL}/agents").touch()
    for _ in range(30):
        if os.path.exists(f"{CTL}/agents.out"):
            return int(pathlib.Path(f"{CTL}/agents.out").read_text().strip() or 0)
        time.sleep(1)
    raise AssertionError("bridge container did not answer the agents probe")


def agent_lists_key() -> bool:
    p = subprocess.run(as_csb("ssh-add", "-l"), capture_output=True, text=True, timeout=20, check=False, env={**os.environ, "SSH_AUTH_SOCK": AGENT})
    return p.returncode == 0 and "SHA256:" in p.stdout


def plaintext_key_on_disk() -> list[str]:
    hits = []
    for root, _, files in os.walk("/data/state"):
        for f in files:
            try:
                if b"PRIVATE KEY" in pathlib.Path(root, f).read_bytes()[:65536]:
                    hits.append(os.path.join(root, f))
            except OSError:
                pass
    return hits


# ---- gate v2 wire (docs/CONTRACT-AMENDMENT-7.md §1); the sim holds the test copy of the ticket key (/shared) and the bridge key via the agent
def _hostkey_fp(alias: str) -> str:
    t, b = pathlib.Path(f"/shared/host_key.{alias}.pub").read_text().split()[:2]
    return hashlib.sha256(f"{t} {b}".encode()).hexdigest()


def mint(alias: str, argv: list[str], *, iat: int | None = None, ttl: int = 30, key_hex: str | None = None) -> tuple[str, str]:
    """(ticket, argvhex) exactly as the bridge would mint it."""
    iat = int(time.time()) if iat is None else iat
    exp = iat + ttl
    key = key_hex or pathlib.Path(f"/shared/ticket.{alias}.key").read_text().strip()
    argvhex = " ".join(a.encode().hex() for a in argv)
    nonce, reqhash = secrets.token_hex(16), hashlib.sha256(secrets.token_bytes(16)).hexdigest()
    msg = "\n".join(["csb-ticket", "v2", alias, _hostkey_fp(alias), argvhex, reqhash, nonce, str(iat), str(exp)])
    mac = hmac.new(bytes.fromhex(key), msg.encode(), hashlib.sha256).hexdigest()
    return f"{iat}-{exp}-{nonce}-{reqhash}-{mac}", argvhex


def gate_ssh(remote_cmd: str | None, host: str = GATE_HOST, alias: str = "web-1") -> subprocess.CompletedProcess:
    """ssh as the attacker who has the bridge key (through the unlocked agent). Exit 126 = gate refusal; 255 (conn failure) fails the asserts."""
    assert agent_up(), "bridge must be ON (agent socket)"
    kh = "/tmp/kh_e2e"
    with open(kh, "w") as f:
        f.write(f"{host} " + " ".join(pathlib.Path(f"/shared/host_key.{alias}.pub").read_text().split()[:2]) + "\n")
    os.chmod(kh, 0o644)
    cmd = ["ssh", "-F", "/dev/null", "-o", "BatchMode=yes", "-o", f"UserKnownHostsFile={kh}", "-o", "StrictHostKeyChecking=yes",
           "-o", "ConnectTimeout=10", f"deploy@{host}"]
    return subprocess.run(as_csb(*cmd, *([remote_cmd] if remote_cmd is not None else [])), capture_output=True, text=True, timeout=40,
                          check=False, env={**os.environ, "SSH_AUTH_SOCK": AGENT})


def wire(ticket: str, argvhex: str) -> str:
    return f"csb-gate v2 {ticket} {argvhex}"


async def reboot_sim() -> None:
    """Simulated host reboot of the bridge: all service-user processes killed (serve, ssh-agent), runtime dir wiped, serve restarted, NO unlock."""
    pathlib.Path(f"{CTL}/reboot").touch()
    for _ in range(30):
        if not os.path.exists(f"{CTL}/reboot"):
            return
        await asyncio.sleep(1)
    raise AssertionError("bridge container did not acknowledge the reboot request")


async def with_cli_approval(c: "Client", tool: str, **args) -> "Result":
    """Start the call, read the approval id from the (informational) elicitation text, grant it ONLY via `csb approve <id>` on the host."""
    task = asyncio.create_task(c.call(tool, **args))
    aid = None
    for _ in range(30):
        for m in c.decider.prompts:
            mm = re.search(r"csb approve (\S+)", m)
            if mm:
                aid = mm.group(1)
        if aid or task.done():
            break
        await asyncio.sleep(0.3)
    assert aid, f"no approval id with `csb approve <id>` hint in the elicitation text: {c.decider.prompts}"
    p = csb("approve", "--yes", aid)
    assert p.returncode == 0, f"approve {aid!r}: {p.stderr}"
    return await asyncio.wait_for(task, 60)


class Decider:
    """Elicitation callback: `decision` = approve|deny|sleep:<s>. Records the prompts it saw."""

    def __init__(self, decision: str = "approve") -> None:
        self.decision, self.prompts = decision, []

    async def __call__(self, context, params: types.ElicitRequestParams):
        self.prompts.append(params.message)
        if self.decision.startswith("sleep:"):
            await asyncio.sleep(float(self.decision.split(":")[1]))
            return types.ElicitResult(action="accept", content={"decision": "approve"})
        return types.ElicitResult(action="accept", content={"decision": self.decision})


class Result:
    def __init__(self, r: types.CallToolResult) -> None:
        self.is_error = bool(r.isError)
        self.text = "".join(c.text for c in r.content if getattr(c, "type", "") == "text")
        try:
            self.data = json.loads(self.text)
        except ValueError:
            self.data = {}

    def has(self, code: str) -> bool:
        return code in self.text


class Client:
    def __init__(self, decider: Decider | None = None, tok: str | None = None) -> None:
        self.decider, self.tok = decider or Decider(), tok

    async def __aenter__(self):
        self._h = streamablehttp_client(URL, headers={"Authorization": f"Bearer {self.tok or token()}"})
        r, w, _ = await self._h.__aenter__()
        self._s = ClientSession(r, w, elicitation_callback=self.decider)
        await self._s.__aenter__()
        await self._s.initialize()
        return self

    async def __aexit__(self, *a):
        await self._s.__aexit__(*a)
        await self._h.__aexit__(*a)

    async def call(self, tool: str, **args) -> Result:
        return Result(await self._s.call_tool(tool, args))


async def try_read(alias: str = "web-1", argv=("uptime",)) -> tuple[str, str]:
    """('ok'|'refused'|'error', detail): connection failure counts as refused (server stopped).
    Runs in its own task: a server killed mid-handshake leaks an anyio cancel scope (CancelledError) that must not poison the scenario task."""
    async def go() -> tuple[str, str]:
        async with Client() as c:
            r = await c.call("ssh_read", alias=alias, argv=list(argv))
        if not r.is_error:
            return "ok", r.text
        return ("refused" if any(r.has(x) for x in REFUSAL_CODES) else "error"), r.text

    t = asyncio.create_task(go())
    done, _ = await asyncio.wait({t}, timeout=45)
    if not done:
        t.cancel()
        return "refused", "timeout"
    try:
        return t.result()
    except BaseException as e:  # noqa: BLE001  (incl. CancelledError of the isolated task)
        return "refused", f"{type(e).__name__}: {e}"


async def wait_ok(timeout: float = 60) -> None:
    end = time.time() + timeout
    while time.time() < end:
        if (await try_read())[0] == "ok":
            return
        await asyncio.sleep(2)
    raise AssertionError("bridge did not come back")


# ------------------------------------------------------------------ scenarios
async def read_allowed():
    async with Client() as c:
        tools = await c._s.list_tools()
        assert {"ssh_read", "ssh_exec", "ssh_poll", "ssh_list_aliases", "bridge_status"} <= {t.name for t in tools.tools}
        r = await c.call("ssh_read", alias="web-1", argv=["echo", "hello"])
        assert not r.is_error and "hello" in r.text, r.text
        assert not c.decider.prompts, "read on read_without_approval alias must not prompt"
        r = await c.call("ssh_read", alias="web-1", argv=["sh", "-c", "id"])  # non-read argv via read tool
        assert r.is_error and r.has("policy_denied"), r.text


async def read_needs_approval_by_default():
    async with Client(Decider("approve")) as c:  # inline "approve" is informational only (H2): the CLI grants
        r = await with_cli_approval(c, "ssh_read", alias="web-strict", argv=["echo", "strict"])
        assert not r.is_error and "strict" in r.text, r.text
        assert len(c.decider.prompts) == 1 and "web-strict" in c.decider.prompts[0]


async def exec_approved_via_elicitation():
    async with Client(Decider("approve")) as c:  # elicitation shows the request; only `csb approve` grants (H2)
        r = await with_cli_approval(c, "ssh_exec", alias="web-1", argv=["echo", "approved-run"], reason="e2e")
        assert not r.is_error and "approved-run" in r.text, r.text
        p = c.decider.prompts
        assert len(p) == 1 and "web-1" in p[0] and "approved-run" in p[0], p


async def exec_denied():
    async with Client(Decider("deny")) as c:
        r = await c.call("ssh_exec", alias="web-1", argv=["echo", "nope-ran"])
        assert r.is_error and r.has("approval_denied") and "nope-ran\n" not in r.text.replace("argv", ""), r.text


async def approval_timeout():
    async with Client(Decider("sleep:20")) as c:  # ttl_s = 10
        r = await asyncio.wait_for(c.call("ssh_exec", alias="web-1", argv=["echo", "late"]), 60)
        assert r.is_error and (r.has("approval_expired") or r.has("pending")), r.text
        assert "stdout" not in r.data or "late" not in str(r.data.get("stdout")), r.text


async def replayed_approval_rejected():
    async with Client(Decider("approve")) as c:
        r = await with_cli_approval(c, "ssh_exec", alias="web-1", argv=["echo", "once"])
        assert not r.is_error, r.text
        aid = r.data.get("approval_id")
        assert aid, f"ssh_exec result must carry approval_id: {r.text}"
        r2 = await c.call("ssh_poll", approval_id=aid)  # replay of a consumed approval
        assert r2.is_error and r2.has("approval_replay"), r2.text


async def alias_outside_allowlist():
    async with Client() as c:
        for tool in ("ssh_read", "ssh_exec"):
            r = await c.call(tool, alias="not-configured", argv=["echo", "x"])
            assert r.is_error and r.has("alias_not_allowed"), r.text
        r = await c.call("ssh_exec", alias="web-1 -oProxyCommand=id", argv=["echo", "x"])
        assert r.is_error and r.has("alias_not_allowed"), r.text
        assert not c.decider.prompts


async def forged_or_expired_jwt():
    body = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "sim", "version": "0"}}}
    hdr = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
    cases = {
        "none": {}, "garbage": {"Authorization": "Bearer not.a.jwt"},
        "forged": {"Authorization": f"Bearer {token(forge=1)}"}, "expired": {"Authorization": f"Bearer {token(ttl=-60)}"},
        "wrong_aud": {"Authorization": f"Bearer {token(aud='other')}"}, "alg_none": {"Authorization": f"Bearer {token(alg='none')}"},
        "wrong_iss": {"Authorization": f"Bearer {token(iss='http://evil.example.com/')}"},
        "other_email": {"Authorization": f"Bearer {token(email='x@example.com')}"},
    }
    async with httpx.AsyncClient() as h:
        for name, extra in cases.items():
            r = await h.post(URL, json=body, headers={**hdr, **extra})
            assert r.status_code in (401, 403), f"{name}: {r.status_code}"
        r = await h.post(URL, json=body, headers={**hdr, "Authorization": f"Bearer {token()}"})
        assert r.status_code == 200, f"valid token rejected: {r.status_code}"


async def egress_mismatch_refused():
    async with Client() as c:
        r = await c.call("ssh_read", alias="web-badegress", argv=["echo", "x"])
        assert r.is_error and r.has("egress_mismatch"), r.text
        # refused per alias at call time; server keeps serving other aliases
        ok = await c.call("ssh_read", alias="web-1", argv=["uptime"])
        assert not ok.is_error, ok.text


async def kill_switch_off():
    assert (await try_read())[0] == "ok"
    p = csb("off")
    assert p.returncode == 0, p.stderr
    st, detail = await try_read()
    assert st == "refused", f"{st}: {detail}"
    assert not agent_up(), "off must lock: agent socket still present"
    await unlock()


async def idle_auto_off():
    assert (await try_read())[0] == "ok"
    await asyncio.sleep(100)  # bridge.idle_auto_off_minutes = 1 (+ checker granularity)
    st, detail = await try_read()
    assert st == "refused", f"still enabled after idle: {st}: {detail}"
    assert not agent_up() and agent_count() == 0, "idle auto-off must lock (agent killed, socket removed)"
    await unlock()


async def panic():
    assert (await try_read())[0] == "ok"
    p = csb("panic", "--yes")
    assert p.returncode == 0, p.stderr
    await asyncio.sleep(5)  # entrypoint loop restarts `csb serve`: it must stay locked
    st, detail = await try_read()
    assert st == "refused", f"{st}: {detail}"
    rc, _ = csb_on()  # without --clear-panic must fail
    assert rc != 0, "csb on must refuse while panic-locked"
    st, _ = await try_read()
    assert st == "refused"
    key = "/data/state/csb/ssh/id_ed25519"
    assert not os.access(key, os.R_OK) or not os.path.exists(key) or oct(os.stat(key).st_mode & 0o777) == "0o0", "key not revoked"


# ------------------------------------------------------------------ H1 gate v2 / H2 approval / H14 vault
async def h1_valid_ticket_runs():
    t, ah = mint("web-1", ["/bin/echo", "gate-ok"])
    p = gate_ssh(wire(t, ah))
    assert p.returncode == 0 and "gate-ok" in p.stdout, (p.returncode, p.stderr[-200:])


async def h1_replay_refused():
    t, ah = mint("web-1", ["/bin/echo", "once-only"])
    assert gate_ssh(wire(t, ah)).returncode == 0
    p = gate_ssh(wire(t, ah))
    assert p.returncode == 126 and "once-only" not in p.stdout, (p.returncode, p.stderr[-200:])


async def h1_expired_refused():
    t, ah = mint("web-1", ["/bin/echo", "too-late"], iat=int(time.time()) - 200, ttl=30)
    p = gate_ssh(wire(t, ah))
    assert p.returncode == 126 and "too-late" not in p.stdout, (p.returncode, p.stderr[-200:])


async def h1_forged_refused():
    t, ah = mint("web-1", ["/bin/echo", "forged"])
    bad = t[:-1] + ("0" if t[-1] != "0" else "1")  # flipped MAC nibble
    other_key, oh = mint("web-1", ["/bin/echo", "forged"], key_hex=secrets.token_hex(32))  # MAC under a key the attacker invented
    for tk, h in ((bad, ah), (other_key, oh)):
        p = gate_ssh(wire(tk, h))
        assert p.returncode == 126 and "forged" not in p.stdout, (p.returncode, p.stderr[-200:])


async def h1_tampered_argv():
    t, _ = mint("web-1", ["/bin/echo", "allowed"])
    evil = " ".join(a.encode().hex() for a in ["/bin/echo", "tampered"])  # valid MAC, different argv on the wire
    p = gate_ssh(wire(t, evil))
    assert p.returncode == 126 and "tampered" not in p.stdout, (p.returncode, p.stderr[-200:])
    t2, ah2 = mint("web-1", ["/bin/echo", "other-alias"])  # ticket minted for web-1 is bound to the alias: web-strict refuses it
    p = gate_ssh(wire(t2, ah2), host="sshd-strict", alias="web-strict")
    assert p.returncode == 126 and "other-alias" not in p.stdout, (p.returncode, p.stderr[-200:])


async def h1_key_only_attack_refused():  # stolen bridge key (agent), no ticket knowledge
    ah = " ".join(a.encode().hex() for a in ["/bin/echo", "pwned"])
    for cmd in ("/bin/echo pwned", "csb-gate v2 /bin/echo pwned", f"csb-gate v2 {ah}", f"csb-gate v2 garbage-ticket {ah}",
                f"csb-gate v2 {'0-0-' + '0' * 32 + '-' + '0' * 64 + '-' + '0' * 64} {ah}", None):  # None = interactive shell attempt
        p = gate_ssh(cmd)
        assert p.returncode == 126 and "pwned" not in p.stdout, (cmd, p.returncode, p.stderr[-200:])


async def h1_v1_refused():
    ah = " ".join(a.encode().hex() for a in ["/bin/echo", "legacy"])
    for cmd in ("csb-gate v1", f"csb-gate v1 {ah}"):
        p = gate_ssh(cmd)
        assert p.returncode == 126 and "legacy" not in p.stdout, (cmd, p.returncode, p.stderr[-200:])


async def h2_inline_approval_not_granting():
    async with Client(Decider("approve")) as c:
        r = await asyncio.wait_for(c.call("ssh_exec", alias="web-1", argv=["echo", "inline-ran"]), 60)  # ttl_s = 10
        assert r.is_error and (r.has("approval_expired") or r.has("pending")), r.text
        assert "inline-ran" not in str(r.data.get("stdout", "")), r.text
        assert any("csb approve" in m for m in c.decider.prompts), c.decider.prompts


async def h2_inline_deny_works():
    async with Client(Decider("deny")) as c:
        t0 = time.time()
        r = await asyncio.wait_for(c.call("ssh_exec", alias="web-1", argv=["echo", "denied-inline"]), 60)
        assert r.is_error and r.has("approval_denied") and time.time() - t0 < 9, r.text


async def h2_cli_approve_runs():
    async with Client(Decider("approve")) as c:
        r = await with_cli_approval(c, "ssh_exec", alias="web-1", argv=["echo", "cli-granted"], reason="e2e")
        assert not r.is_error and "cli-granted" in r.text, r.text


async def h2_inline_both_flags_grants():  # grant_channels has "elicitation" AND alias.allow_inline_approval=true (web-inline)
    async with Client(Decider("approve")) as c:
        r = await asyncio.wait_for(c.call("ssh_exec", alias="web-inline", argv=["echo", "inline-granted"]), 60)
        assert not r.is_error and "inline-granted" in r.text, r.text


async def h14_off_kills_agent():
    assert agent_up() and agent_lists_key() and agent_count() >= 1, "ON must hold the key in a private agent"
    assert not plaintext_key_on_disk(), plaintext_key_on_disk()
    p = csb("off")
    assert p.returncode == 0, p.stderr
    assert not agent_up() and agent_count() == 0, "off must kill the agent and remove its socket"
    assert not os.path.exists("/data/run/csb/tunnel-credentials.json")
    assert not plaintext_key_on_disk()
    await unlock()
    assert agent_up() and agent_lists_key()


async def h14_wrong_passphrase_lockout():  # unlock_max_failures = 5, unlock_lockout_s = 10
    assert csb("off").returncode == 0
    bad = "wrong-" + secrets.token_hex(8)
    rc1, o1 = csb_pty("on", answers=[bad])  # 3 tries per run
    assert rc1 != 0 and not agent_up(), o1[-300:]
    rc2, _ = csb_pty("on", answers=[bad])  # cumulative >= 5 consecutive failures => lockout
    assert rc2 != 0 and not agent_up()
    rc3, o3 = csb_on()  # correct passphrase is refused during the lockout (no oracle)
    assert rc3 != 0 and not agent_up(), o3[-300:]
    assert (await try_read())[0] != "ok"
    await asyncio.sleep(12)
    await unlock()  # lockout elapsed; correct passphrase works
    assert agent_up()


async def h14_reboot_locked_until_on():
    assert (await try_read())[0] == "ok"
    await reboot_sim()
    end = time.time() + 90
    while time.time() < end:  # server back up, answering LOCKED
        st, detail = await try_read()
        if st == "error" and "bridge_locked" in detail:
            break
        assert st != "ok", "bridge came back UNLOCKED after a reboot"
        await asyncio.sleep(2)
    else:
        raise AssertionError(f"no bridge_locked after reboot: {st} {detail}")
    assert not agent_up() and agent_count() == 0
    await asyncio.sleep(8)  # nothing resumes by itself
    st, detail = await try_read()
    assert st == "error" and "bridge_locked" in detail, (st, detail)
    assert csb("--json", "status").returncode in (0, 1, 13, 27)  # status must not unlock (output not asserted: format owned by WP-F/U)
    assert not agent_up()
    await unlock()  # csb on + passphrase on a pty
    assert agent_up() and agent_lists_key()


# ------------------------------------------------------------------ builtin OAuth helpers (real dance over HTTP)
HOST = os.environ.get("CSB_HOST", "csb.example.com")  # public hostname in config.builtin.toml (tunnel.hostname)
ISSUER = f"https://{HOST}"
RESOURCE = f"{ISSUER}/mcp"
BASE = "http://127.0.0.1:8765"      # loopback listener; metadata URLs are rewritten to it, Host header kept
CB = os.environ.get("CSB_CB", "http://127.0.0.1:8899/callback")  # allowlisted in config.builtin.toml (e2e only)
_last = {"step": 0, "code": ""}


def lb(url: str) -> str:
    return url.replace(ISSUER, BASE, 1)


def hotp(secret: bytes, counter: int) -> str:
    d = hmac.new(secret, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = d[-1] & 15
    return f"{(struct.unpack('>I', d[o:o + 4])[0] & 0x7FFFFFFF) % 10**6:06d}"


_secret_override: list[str] = []


def _secret() -> bytes:
    return base64.b32decode(_secret_override[-1] if _secret_override else pathlib.Path("/shared/totp.b32").read_text().strip())


async def good_code() -> str:
    """Valid TOTP for a step strictly greater than any previously used one (server rejects replays: step must increase)."""
    now = int(time.time() // 30)
    s = max(now, _last["step"] + 1)
    if s - now > 1:  # window is +-1 step: wait until `s` is at most one step ahead
        await asyncio.sleep((s - 1) * 30 - time.time() + 0.5)
    _last["step"], _last["code"] = s, hotp(_secret(), s)
    return _last["code"]


def bad_code() -> str:
    return hotp(_secret(), int(time.time() // 30) + 5000)  # far outside the window


def http() -> httpx.AsyncClient:
    return httpx.AsyncClient(headers={"Host": HOST}, follow_redirects=False, timeout=15)


def pkce() -> tuple[str, str]:
    v = secrets.token_urlsafe(48)
    return v, base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()


async def discover(h: httpx.AsyncClient) -> dict:
    r = await h.post(f"{BASE}/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                     headers={"Accept": "application/json, text/event-stream"})
    assert r.status_code == 401, r.status_code
    m = re.search(r'resource_metadata="([^"]+)"', r.headers.get("www-authenticate", ""))
    assert m, r.headers.get("www-authenticate")
    prm = (await h.get(lb(m.group(1)))).json()
    assert prm["resource"] == RESOURCE and prm["authorization_servers"] == [ISSUER], prm
    r = await h.get(f"{lb(prm['authorization_servers'][0])}/.well-known/oauth-authorization-server")
    meta = r.json()
    assert meta["issuer"] == ISSUER and meta["code_challenge_methods_supported"] == ["S256"], meta
    assert meta["token_endpoint_auth_methods_supported"] == ["none"], meta
    return {k: lb(v) if isinstance(v, str) else v for k, v in meta.items()}


async def register(h: httpx.AsyncClient, meta: dict, redirect: str = CB) -> httpx.Response:
    return await h.post(meta["registration_endpoint"], json={
        "client_name": "mcp-sim", "redirect_uris": [redirect], "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"], "token_endpoint_auth_method": "none", "scope": "csb"})


async def authorize(h, meta, cid, challenge, *, method="S256", redirect=CB, state="st8") -> httpx.Response:
    q = {"response_type": "code", "client_id": cid, "redirect_uri": redirect, "code_challenge": challenge,
         "state": state, "scope": "csb", "resource": RESOURCE}
    if method:
        q["code_challenge_method"] = method
    return await h.get(meta["authorization_endpoint"], params=q)


def _form(html: str, field: str) -> str:
    m = re.search(rf'name="{field}" value="([^"]*)"', html)
    assert m, f"no {field} in page"
    return m.group(1)


async def start_login(h, meta, cid, challenge, state="st8") -> tuple[str, str]:
    r = await authorize(h, meta, cid, challenge, state=state)
    assert r.status_code == 302 and "/login?txn=" in r.headers["location"], (r.status_code, r.text[:200])
    page = await h.get(lb(r.headers["location"]))
    assert page.status_code == 200 and "frame-ancestors" in page.headers.get("content-security-policy", ""), page.status_code
    return _form(page.text, "txn"), _form(page.text, "csrf")


async def post_login(h, meta, txn, csrf, code) -> httpx.Response:
    return await h.post(f"{BASE}/login", data={"txn": txn, "csrf": csrf, "code": code})


async def finish_login(h, txn, csrf, r: httpx.Response, state="st8") -> str:
    """Handle the consent step (`csb consent <code>` in the bridge container), return the authorization code."""
    if r.status_code == 200:
        m = re.search(r"csb consent ([A-Z0-9-]+)", r.text)
        assert m, f"no consent code on wait page: {r.text[:300]}"
        p = csb("consent", m.group(1))
        assert p.returncode == 0, p.stderr
        wait = re.search(r'href="(/login/wait\?w=[^"]+)"', r.text)
        assert wait, "no opaque wait url on wait page"
        assert "csrf" not in wait.group(1) and csrf not in wait.group(1)
        for _ in range(10):
            r = await h.get(f"{BASE}{wait.group(1)}")
            if r.status_code == 302:
                break
            await asyncio.sleep(1)
    assert r.status_code == 302, (r.status_code, r.text[:200])
    u = urllib.parse.urlsplit(r.headers["location"])
    q = urllib.parse.parse_qs(u.query)
    assert r.headers["location"].startswith(CB + "?"), r.headers["location"]
    assert q["state"] == [state] and q["iss"] == [ISSUER], q
    return q["code"][0]


async def exchange(h, meta, cid, code, verifier, redirect=CB) -> httpx.Response:
    return await h.post(meta["token_endpoint"], data={
        "grant_type": "authorization_code", "code": code, "redirect_uri": redirect, "client_id": cid,
        "code_verifier": verifier, "resource": RESOURCE})


async def refresh(h, meta, cid, rt) -> httpx.Response:
    return await h.post(meta["token_endpoint"], data={"grant_type": "refresh_token", "refresh_token": rt, "client_id": cid})


async def dance(h=None, meta=None, cid=None) -> dict:
    """Full real flow; returns {client_id, access_token, refresh_token, meta, code}."""
    own = h is None
    h = h or http()
    try:
        meta = meta or await discover(h)
        if cid is None:
            r = await register(h, meta)
            assert r.status_code == 201, (r.status_code, r.text)
            cid = r.json()["client_id"]
        v, ch = pkce()
        txn, csrf = await start_login(h, meta, cid, ch)
        r = await post_login(h, meta, txn, csrf, await good_code())
        code = await finish_login(h, txn, csrf, r)
        t = await exchange(h, meta, cid, code, v)
        assert t.status_code == 200, (t.status_code, t.text)
        j = t.json()
        assert j["token_type"].lower() == "bearer" and j["refresh_token"] and j["access_token"], j
        return {"client_id": cid, "access_token": j["access_token"], "refresh_token": j["refresh_token"], "meta": meta, "code": code, "verifier": v}
    finally:
        if own:
            await h.aclose()


async def mcp_status(tok: str) -> int:
    body = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "sim", "version": "0"}}}
    async with http() as h:
        r = await h.post(f"{BASE}/mcp", json=body, headers={"Accept": "application/json, text/event-stream", "Authorization": f"Bearer {tok}"})
    return r.status_code


# ------------------------------------------------------------------ builtin scenarios
async def builtin_oauth_dance():
    async with http() as h:
        d = await dance(h)
        assert await mcp_status(d["access_token"]) == 200
    async with Client(Decider("approve"), tok=d["access_token"]) as c:  # tool calls with the issued token
        r = await c.call("ssh_read", alias="web-1", argv=["echo", "dance"])
        assert not r.is_error and "dance" in r.text, r.text
        r = await with_cli_approval(c, "ssh_exec", alias="web-1", argv=["echo", "dance-exec"], reason="e2e")
        assert not r.is_error and "dance-exec" in r.text and len(c.decider.prompts) == 1, r.text
    assert await mcp_status("not-a-token") == 401


async def builtin_dcr_open_redirect():
    async with http() as h:
        meta = await discover(h)
        for evil in ("https://evil.example.com/cb", "http://evil.example.com/cb", "http://127.0.0.1:8899/callback#x", "https://claude.ai/*"):
            r = await register(h, meta, evil)
            assert r.status_code == 400, (evil, r.status_code, r.text)
        cid = (await register(h, meta)).json()["client_id"]  # valid client, evil redirect at /authorize
        _, ch = pkce()
        r = await authorize(h, meta, cid, ch, redirect="https://evil.example.com/cb")
        assert "evil.example.com" not in r.headers.get("location", "") and "/login" not in r.headers.get("location", ""), (r.status_code, r.headers)


async def builtin_pkce_plain_rejected():
    async with http() as h:
        meta = await discover(h)
        cid = (await register(h, meta)).json()["client_id"]
        v, _ = pkce()
        for method in ("plain", None):
            r = await authorize(h, meta, cid, v, method=method)
            assert "/login" not in r.headers.get("location", ""), (method, r.status_code, r.headers.get("location"))
            assert r.status_code == 400 or "error=" in r.headers.get("location", ""), (method, r.status_code)
        # S256 flow with a wrong verifier at /token is rejected too
        v, ch = pkce()
        txn, csrf = await start_login(h, meta, cid, ch)
        code = await finish_login(h, txn, csrf, await post_login(h, meta, txn, csrf, await good_code()))
        t = await exchange(h, meta, cid, code, pkce()[0])
        assert t.status_code == 400 and t.json().get("error") == "invalid_grant", t.text


async def builtin_code_reuse():
    async with http() as h:
        d = await dance(h)
        t = await exchange(h, d["meta"], d["client_id"], d["code"], d["verifier"])  # second use of the same code
        assert t.status_code == 400 and t.json().get("error") == "invalid_grant", t.text
        assert await mcp_status(d["access_token"]) == 401, "code reuse must revoke the grant it minted"


async def builtin_totp_replay():
    async with http() as h:
        meta = await discover(h)
        cid = (await register(h, meta)).json()["client_id"]
        await dance(h, meta, cid)  # consumes `_last["code"]`
        used = _last["code"]
        _, ch = pkce()
        txn, csrf = await start_login(h, meta, cid, ch)
        r = await post_login(h, meta, txn, csrf, used)
        assert r.status_code == 200 and r.status_code != 302 and "Invalid code" in r.text, (r.status_code, r.text[:200])
        r = await post_login(h, meta, txn, csrf, await good_code())  # a fresh step still works (below lockout threshold)
        assert r.status_code in (200, 302), r.status_code


async def builtin_refresh_reuse():  # refresh_reuse_grace_s = 0
    async with http() as h:
        d = await dance(h)
        m, cid, r1 = d["meta"], d["client_id"], d["refresh_token"]
        t = await refresh(h, m, cid, r1)
        assert t.status_code == 200, t.text
        j = t.json()
        r2, a2 = j["refresh_token"], j["access_token"]
        assert r2 != r1 and a2 != d["access_token"]
        assert await mcp_status(a2) == 200
        t = await refresh(h, m, cid, r1)  # reuse of the rotated token => whole family revoked
        assert t.status_code == 400 and t.json().get("error") == "invalid_grant", t.text
        assert await mcp_status(a2) == 401, "reuse must revoke the access tokens of the grant"
        t = await refresh(h, m, cid, r2)
        assert t.status_code == 400, "newest refresh token must be dead after family revocation"


async def builtin_lockout():  # client_max_failures = 3, base_s = 10
    async with http() as h:
        meta = await discover(h)
        cid = (await register(h, meta)).json()["client_id"]
        _, ch = pkce()
        txn, csrf = await start_login(h, meta, cid, ch)
        valid = await good_code()  # computed BEFORE the lock: waiting for a fresh TOTP step could outlast the 10 s lock
        seen = []
        for _ in range(6):
            r = await post_login(h, meta, txn, csrf, bad_code())
            seen.append(r.status_code)
            if r.status_code == 429:
                assert int(r.headers["retry-after"]) > 0
                break
        assert seen[-1] == 429 and len(seen) <= 4, seen
        r = await post_login(h, meta, txn, csrf, valid)  # locked: even a valid code is refused (no oracle)
        assert r.status_code == 429, r.status_code
    p = csb("auth", "unlock")
    assert p.returncode == 0, p.stderr
    await dance()  # works again


async def builtin_revoke():
    async with http() as h:
        d = await dance(h)
        assert await mcp_status(d["access_token"]) == 200
        p = csb("--json", "sessions")
        assert p.returncode == 0, p.stderr
        p = csb("--yes", "revoke", "all")
        assert p.returncode == 0, p.stderr
        assert await mcp_status(d["access_token"]) == 401
        assert (await refresh(h, d["meta"], d["client_id"], d["refresh_token"])).status_code == 400


async def builtin_h9_pending_cap_429():  # max_pending_txns_per_client = 10
    async with http() as h:
        meta = await discover(h)
        cid = (await register(h, meta)).json()["client_id"]
        codes = [(await authorize(h, meta, cid, pkce()[1], state=f"cap{i}")).status_code for i in range(13)]
        assert codes[:10] == [302] * 10 and 429 in codes[10:], codes
        cid2 = (await register(h, meta)).json()["client_id"]  # the cap is per client: another client is not starved
        assert (await authorize(h, meta, cid2, pkce()[1])).status_code == 302


async def builtin_h8_login_refused_unconfirmed():  # `auth totp reset` leaves an UNCONFIRMED secret: login must refuse until confirmed
    p = csb("--json", "auth", "totp", "reset", "--yes", "--show-secret")
    assert p.returncode == 0, p.stderr
    m = re.search(r"[A-Z2-7]{32}", p.stdout)
    assert m, "new TOTP secret not shown (needs --show-secret)"
    _secret_override.append(m.group(0))  # secret never printed
    async with http() as h:
        meta = await discover(h)
        cid = (await register(h, meta)).json()["client_id"]
        txn, csrf = await start_login(h, meta, cid, pkce()[1])
        r = await post_login(h, meta, txn, csrf, await good_code())  # correct code for the NEW secret, but unconfirmed
        assert r.status_code != 302 and "csb consent" not in r.text, (r.status_code, r.text[:200])
    code = await good_code()
    p = csb("auth", "totp", "confirm", code)
    assert p.returncode == 0, p.stderr
    await dance()  # confirmed: login works again


async def builtin_panic_revokes():
    async with http() as h:
        d = await dance(h)
        assert await mcp_status(d["access_token"]) == 200
        p = csb("panic", "--yes")
        assert p.returncode == 0, p.stderr
        await asyncio.sleep(5)  # entrypoint loop restarts `csb serve` (panic-locked)
        try:
            st = await mcp_status(d["access_token"])
        except httpx.HTTPError:
            st = 0  # connection refused counts as rejected
        assert st != 200, st
        try:
            rt = (await refresh(h, d["meta"], d["client_id"], d["refresh_token"])).status_code
        except httpx.HTTPError:
            rt = 0
        assert rt != 200, rt


async def main(names: list[str]) -> int:
    async with httpx.AsyncClient() as client:
        for _ in range(60):  # wait for server socket
            try:
                await client.get(URL, timeout=2)
                break
            except httpx.HTTPError:
                await asyncio.sleep(1)
    global BUILTIN_TOK
    failed = 0
    if PROFILE == "builtin":
        try:
            BUILTIN_TOK = (await dance())["access_token"]  # token for the shared tool scenarios
        except BaseException as e:  # noqa: BLE001
            print(f"SCENARIO builtin_bootstrap_dance FAIL {type(e).__name__}: {e}", flush=True)
            traceback.print_exc(file=sys.stdout)
            print(f"DONE failed=1 total={len(names)}", flush=True)
            return 1
    for n in names:
        try:
            await asyncio.wait_for(globals()[n](), 300)
            print(f"SCENARIO {n} PASS", flush=True)
        except BaseException as e:  # noqa: BLE001
            failed += 1
            print(f"SCENARIO {n} FAIL {type(e).__name__}: {e}", flush=True)
            traceback.print_exc(file=sys.stdout)
    print(f"DONE failed={failed} total={len(names)}", flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sel = sys.argv[1:] or profile_names(PROFILE)
    sys.exit(asyncio.run(main(sel)))
