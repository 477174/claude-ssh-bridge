"""MCP client simulating Claude: runs e2e scenarios against the bridge, prints `SCENARIO <name> PASS|FAIL <detail>`.
Exit 0 iff all selected scenarios pass. Runs in the bridge's network namespace (bridge binds 127.0.0.1 only).
Assumed tool result shape (see docs/contract-requests/WP9.md): JSON text content; errors carry the errors.py `code`."""
import asyncio
import json
import os
import subprocess
import sys
import time
import traceback
import urllib.request

import httpx
from mcp import ClientSession, types
from mcp.client.streamable_http import streamablehttp_client

URL = os.environ.get("CSB_URL", "http://127.0.0.1:8765/mcp")
IDP = os.environ.get("CSB_IDP", "https://fake-access:8080")
CFG = os.environ.get("CSB_CONFIG", "/data/config/csb/config.toml")
REFUSAL_CODES = ("bridge_disabled", "panic_locked")

SCENARIO_NAMES = [
    "read_allowed", "read_needs_approval_by_default", "exec_approved_via_elicitation", "exec_denied",
    "approval_timeout", "replayed_approval_rejected", "alias_outside_allowlist", "forged_or_expired_jwt",
    "egress_mismatch_refused", "kill_switch_off", "idle_auto_off", "panic",  # panic last: destroys the key
]


def token(**q) -> str:
    qs = "&".join(f"{k}={v}" for k, v in q.items())
    return urllib.request.urlopen(f"{IDP}/token?{qs}", timeout=10).read().decode()


def csb(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["setpriv", "--reuid=csb", "--regid=csb", "--init-groups", "csb", "--config", CFG, *args], capture_output=True, text=True, timeout=60, check=False)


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
    """('ok'|'refused'|'error', detail): connection failure counts as refused (server stopped)."""
    try:
        async with Client() as c:
            r = await c.call("ssh_read", alias=alias, argv=list(argv))
        if not r.is_error:
            return "ok", r.text
        return ("refused" if any(r.has(x) for x in REFUSAL_CODES) else "error"), r.text
    except Exception as e:  # noqa: BLE001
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
    async with Client(Decider("approve")) as c:
        r = await c.call("ssh_read", alias="web-strict", argv=["echo", "strict"])
        assert not r.is_error and "strict" in r.text, r.text
        assert len(c.decider.prompts) == 1 and "web-strict" in c.decider.prompts[0]


async def exec_approved_via_elicitation():
    async with Client(Decider("approve")) as c:
        r = await c.call("ssh_exec", alias="web-1", argv=["echo", "approved-run"], reason="e2e")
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
        r = await c.call("ssh_exec", alias="web-1", argv=["echo", "once"])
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
    p = csb("on")
    assert p.returncode == 0, p.stderr
    await wait_ok()


async def idle_auto_off():
    assert (await try_read())[0] == "ok"
    await asyncio.sleep(100)  # bridge.idle_auto_off_minutes = 1 (+ checker granularity)
    st, detail = await try_read()
    assert st == "refused", f"still enabled after idle: {st}: {detail}"
    p = csb("on")
    assert p.returncode == 0, p.stderr
    await wait_ok()


async def panic():
    assert (await try_read())[0] == "ok"
    p = csb("panic", "--yes")
    assert p.returncode == 0, p.stderr
    await asyncio.sleep(5)  # entrypoint loop restarts `csb serve`: it must stay locked
    st, detail = await try_read()
    assert st == "refused", f"{st}: {detail}"
    p = csb("on")  # without --clear-panic must fail
    assert p.returncode != 0, "csb on must refuse while panic-locked"
    st, _ = await try_read()
    assert st == "refused"
    key = "/data/state/csb/ssh/id_ed25519"
    assert not os.access(key, os.R_OK) or not os.path.exists(key) or oct(os.stat(key).st_mode & 0o777) == "0o0", "key not revoked"


async def main(names: list[str]) -> int:
    async with httpx.AsyncClient() as client:
        for _ in range(60):  # wait for server socket
            try:
                await client.get(URL, timeout=2)
                break
            except httpx.HTTPError:
                await asyncio.sleep(1)
    failed = 0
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
    sel = sys.argv[1:] or SCENARIO_NAMES
    sys.exit(asyncio.run(main(sel)))
