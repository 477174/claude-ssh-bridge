"""Simple-model e2e (runs as root inside the host container = the owner/admin; the target is a PRISTINE sshd).
Prints `SCENARIO <name> PASS|FAIL <detail>` and `DONE failed=N total=M`. Stand-ins (docker/host/shims): systemctl (+ socket-activated executor), loginctl, cloudflared."""
import asyncio
import base64
import json
import os
import pathlib
import subprocess
import sys
import time
import traceback

sys.path.insert(0, "/app/docker/host")
import simlib
from pty_run import pty_run

CFG = "/etc/csb/config.toml"
SHARED = pathlib.Path("/shared")
HOST = simlib.HOST
RESULTS: list[tuple[str, bool]] = []
TOK: dict[str, str] = {}
os.environ.update(CSB_CONFIG=CFG, CSB_TEST_CHECK_INTERVAL_S="5")


def sh(*argv: str, check: bool = True, **env: str) -> subprocess.CompletedProcess:
    p = subprocess.run(argv, capture_output=True, text=True, timeout=180, check=False, env={**os.environ, **env})
    if check and p.returncode:
        raise AssertionError(f"{' '.join(argv)} -> {p.returncode}: {(p.stderr or p.stdout)[-500:]}")
    return p


def as_csb(*argv: str) -> subprocess.CompletedProcess:
    return sh("setpriv", "--reuid=csb", "--regid=csb", "--init-groups", *argv, check=False, HOME="/home/csb")


def js(*args: str) -> dict:
    p = simlib.csb("--json", *args)
    assert p.returncode == 0, f"csb {' '.join(args)}: {p.stdout[-400:]}{p.stderr[-400:]}"
    return json.loads(p.stdout.strip().splitlines()[-1])["data"]


def wait_file(p: str, t: int = 120) -> None:
    for _ in range(t):
        if pathlib.Path(p).is_file() and pathlib.Path(p).stat().st_size:
            return
        time.sleep(1)
    raise AssertionError(f"timeout waiting for {p}")


def target_state() -> str:
    for f in ("target.state.after",):
        (SHARED / f).unlink(missing_ok=True)
    (SHARED / "target.probe").touch()
    wait_file(str(SHARED / "target.state.after"), 30)
    return (SHARED / "target.state.after").read_text()


def prepare_owner() -> None:
    """Root is the owner: the key it already uses for the target (+ ssh alias + trusted host key) and a cloudflared login + tunnel."""
    wait_file("/shared/host_key.pub")
    ssh = pathlib.Path("/root/.ssh")
    ssh.mkdir(mode=0o700, exist_ok=True)
    sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "owner@e2e", "-f", str(ssh / "id_ed25519"))
    tmp = SHARED / "owner_key.pub.tmp"
    tmp.write_text((ssh / "id_ed25519.pub").read_text())
    tmp.chmod(0o644)
    tmp.replace(SHARED / "owner_key.pub")
    (ssh / "config").write_text("Host web-1\n  HostName sshd-target\n  User deploy\n  IdentityFile ~/.ssh/id_ed25519\n")
    hk = " ".join((SHARED / "host_key.pub").read_text().split()[:2])
    (ssh / "known_hosts").write_text(f"sshd-target {hk}\n")
    cf = pathlib.Path("/root/.cloudflared")
    cf.mkdir(mode=0o700, exist_ok=True)
    (cf / "cert.pem").write_text("-----BEGIN ARGO TUNNEL TOKEN-----\ne30=\n-----END ARGO TUNNEL TOKEN-----\n")
    tid = "5f1c1c1c-0000-4000-8000-000000000001"
    (cf / f"{tid}.json").write_text(json.dumps({"AccountTag": "a" * 32, "TunnelID": tid, "TunnelSecret": base64.b64encode(b"s" * 32).decode()}))
    (cf / f"{tid}.json").chmod(0o600)


def report(name: str, ok: bool, detail: str = "") -> bool:
    RESULTS.append((name, ok))
    print(f"SCENARIO {name} {'PASS' if ok else 'FAIL'} {detail}", flush=True)
    return ok


def totp_prompt_code() -> str:
    return simlib.hotp(simlib.secret(), int(time.time() // 30) - 1)  # previous step: later logins use a newer one (replay guard)


def enrol_like_an_authenticator() -> None:
    """The wizard shows the QR on the terminal only: the sim plays the authenticator by re-enrolling out of band (newest pending secret wins)."""
    simlib.TOTP_B32["v"] = js("auth", "totp", "enroll", "--show-secret")["secret_b32"]


def wizard(*extra: str) -> tuple[int, str]:
    argv = ["csb", "setup", "--yes", "--aliases", "web-1", "--hostname", HOST, "--service-user", "csb", "--first-grant-timeout", "0", *extra]
    return pty_run(argv, {r"Scan with your authenticator app": enrol_like_an_authenticator, r"\(6 digits\): ": totp_prompt_code}, scrub=())


def restart_daemon() -> None:
    as_csb("systemctl", "--user", "restart", "csb.service")
    for _ in range(60):
        if simlib.csb("--json", "status").returncode == 0 and json.loads(simlib.csb("--json", "status").stdout.strip().splitlines()[-1])["data"].get("daemon"):
            return
        time.sleep(1)
    raise AssertionError("daemon did not come back")


def set_config(key: str, value: str) -> None:
    p = simlib.csb("config", "set", key, value)
    assert p.returncode == 0, p.stderr + p.stdout
    p = as_csb("csb", "--config", CFG, "config", "apply")  # regenerate the derived artefacts (the daemon refuses to start on config_drift)
    assert p.returncode == 0, p.stderr + p.stdout


async def fresh_on() -> str:
    """Daemon restarted with the current config, bridge ON, a new grant; returns the access token."""
    restart_daemon()  # picks up the config just applied (a running daemon keeps the config it started with)
    simlib.csb("off")
    p = simlib.csb("on")
    assert p.returncode == 0, p.stdout + p.stderr
    TOK["v"] = (await simlib.dance())["access_token"]
    return TOK["v"]


def tunnel_running() -> bool:
    return bool(js("status")["tunnel"]["process_running"])


def executor_call(code: str, user: str | None = None) -> subprocess.CompletedProcess:
    py = ["python", "-c", "import asyncio,sys\nfrom csb.adapters.executor_client import ExecutorClient\nfrom csb.ports import SshRequest\n"
          "from csb.errors import CsbError\nc=ExecutorClient('/run/csb/executor.sock')\n" + code]
    if user:
        py = ["setpriv", f"--reuid={user}", f"--regid={user}", "--init-groups", *py]
    return subprocess.run(py, capture_output=True, text=True, timeout=60, check=False)


EXEC_PROBE = ("async def go():\n    try:\n        r=await c.run(SshRequest('web-1',('echo','direct'),10,1000)); print('OK',r.stdout.strip())\n"
              "    except CsbError as e: print('ERR',e.code)\nasyncio.run(go())")

# ------------------------------------------------------------------ scenarios


async def s_wizard_done():
    prepare_owner()
    rc, out = wizard()
    print(out[-5000:], flush=True)
    assert rc == 0 and "doctor: done" in out, f"rc={rc}"
    assert simlib.TOTP_B32["v"], "authenticator never enrolled"
    assert "unlock" not in out.lower() and "passphrase" not in out.lower() and "consent" not in out.lower(), "old-model words in the wizard output"


async def s_unauthenticated_401():
    assert await simlib.mcp_status(None) == 401
    assert await simlib.mcp_status("not-a-token") == 401


async def s_executor_refuses_when_off():
    st = js("status")
    assert st["executor"]["on"] is False, st["executor"]
    p = executor_call(EXEC_PROBE)
    assert "ERR bridge_disabled" in p.stdout, p.stdout + p.stderr


async def s_on_and_oauth_totp_dance_no_consent():
    p = simlib.csb("on")
    assert p.returncode == 0, p.stdout + p.stderr
    d = await simlib.dance()  # asserts: login POST redirects straight back (no consent / wait page)
    TOK["v"] = d["access_token"]
    assert await simlib.mcp_status(TOK["v"]) == 200
    assert js("status")["executor"]["on"] is True
    assert js("sessions")["sessions"], "no grant listed"


async def s_setup_check_green_once_a_client_is_authorized():
    # the real host seals new audit segments with the csb-audit-seal.path unit; docker has no systemd: re-running the wizard's units step seals them
    rc, out = wizard("--reconfigure", "units")
    assert rc == 0, out[-800:]
    p = simlib.csb("setup", "--check", "--service-user", "csb")
    assert p.returncode == 0, p.stdout[-800:] + p.stderr[-400:]


async def s_read_and_exec_run_without_approval_in_mode_none():
    async with simlib.Client(TOK["v"]) as c:
        tools = {t.name for t in (await c._s.list_tools()).tools}
        assert {"ssh_read", "ssh_exec", "ssh_poll", "ssh_list_aliases", "bridge_status"} <= tools, tools
        r = await c.call("ssh_read", alias="web-1", argv=["echo", "hello-read"])
        assert not r.is_error and "hello-read" in r.text, r.text
        r = await c.call("ssh_exec", alias="web-1", argv=["sh", "-c", "echo hello-exec; id -un"])
        assert not r.is_error and "hello-exec" in r.text and "deploy" in r.text, r.text
        assert not c.decider.prompts and not js("pending"), "mode none must never ask"


async def s_alias_outside_allowlist_refused():
    async with simlib.Client(TOK["v"]) as c:
        for tool in ("ssh_read", "ssh_exec"):
            r = await c.call(tool, alias="not-configured", argv=["echo", "x"])
            assert r.is_error and r.has("alias_not_allowed"), r.text
        r = await c.call("ssh_exec", alias="web-1 -oProxyCommand=id", argv=["echo", "x"])
        assert r.is_error and r.has("alias_not_allowed"), r.text


async def s_approval_mode_writes_needs_cli_approve():
    set_config("approval.mode", "writes")
    tok = await fresh_on()
    r = await simlib.call_once(tok, "ssh_read", alias="web-1", argv=["uptime"])
    assert not r.is_error and "load average" in r.text, r.text  # reads need no approval in `writes`
    r = await simlib.with_cli_approval(tok, "ssh_exec", alias="web-1", argv=["echo", "approved-write"], reason="e2e")
    assert not r.is_error and "approved-write" in r.text, r.text
    aid = r.data.get("approval_id")
    assert aid, r.text
    r2 = await simlib.call_once(tok, "ssh_poll", approval_id=aid)  # replay of a consumed approval
    assert r2.is_error and r2.has("approval_replay"), r2.text


async def s_approval_mode_all_gates_reads_too():
    set_config("approval.mode", "all")
    tok = await fresh_on()
    r = await simlib.with_cli_approval(tok, "ssh_read", alias="web-1", argv=["uptime"])
    assert not r.is_error and "load average" in r.text, r.text


async def s_approval_deny_runs_nothing():
    async with simlib.Client(TOK["v"]) as c:
        task = asyncio.create_task(c.call("ssh_exec", alias="web-1", argv=["echo", "never-ran"]))
        for _ in range(40):
            rows = js("pending")
            if rows:
                break
            await asyncio.sleep(0.5)
        assert rows, "nothing pending"
        p = simlib.csb("--yes", "deny", rows[0]["approval_id"])
        assert p.returncode == 0, p.stderr + p.stdout
        r = await asyncio.wait_for(task, 60)
        assert r.is_error and r.has("approval_denied") and "never-ran\n" not in r.text.replace("argv", ""), r.text
    set_config("approval.mode", "none")


async def s_off_revokes_grants_and_takes_the_tunnel_down():
    tok = await fresh_on()
    assert await simlib.mcp_status(tok) == 200
    assert tunnel_running() and js("status")["tunnel"]["ingress_active"], "tunnel not up while ON"
    p = simlib.csb("off")
    assert p.returncode == 0, p.stdout + p.stderr
    assert await simlib.mcp_status(tok) in (401, 0), "grant must be revoked on off"
    assert js("status")["executor"]["on"] is False
    assert executor_call(EXEC_PROBE).stdout.startswith("ERR bridge_disabled")
    for _ in range(20):
        if not tunnel_running():
            break
        await asyncio.sleep(0.5)
    else:
        raise AssertionError("tunnel process still running after off")
    assert not js("sessions")["sessions"], "grants survived off"


async def s_idle_auto_off_revokes():
    set_config("bridge.idle_auto_off_minutes", "1")
    tok = await fresh_on()
    r = await simlib.call_once(tok, "ssh_read", alias="web-1", argv=["uptime"])
    assert not r.is_error, r.text
    for _ in range(40):  # 1 min idle + check interval 5 s
        await asyncio.sleep(5)
        if not js("status").get("enabled"):
            break
    else:
        raise AssertionError("idle auto-off did not fire")
    assert await simlib.mcp_status(tok) in (401, 0), "grant must be revoked on idle off"
    assert js("status")["executor"]["on"] is False
    set_config("bridge.idle_auto_off_minutes", "120")


async def s_daemon_user_cannot_read_the_owner_key_or_switch_the_executor_on():
    for path in ("/root/.ssh/id_ed25519", "/root/.ssh/config", "/var/lib/csb-executor/state.json"):
        p = as_csb("cat", path)
        assert p.returncode != 0 and "Permission denied" in p.stderr, (path, p.returncode, p.stderr)
    p = as_csb("ssh", "-F", "/root/.ssh/config", "-o", "BatchMode=yes", "web-1", "true")
    assert p.returncode != 0, "the service user must not be able to ssh with the owner's key"
    p = executor_call("async def go():\n    try:\n        await c.set_on(True, reason='x'); print('ON')\n    except CsbError as e: print('ERR', e.code)\nasyncio.run(go())", user="csb")
    assert "ERR access_denied" in p.stdout, p.stdout + p.stderr
    p = executor_call("print('x')\nfrom csb.config.schema import EXECUTOR_STATE_PATH\nprint(open(EXECUTOR_STATE_PATH).read())", user="csb")
    assert p.returncode != 0 and "PermissionError" in p.stderr, p.stderr[-300:]


async def s_panic_revokes_stops_executor_and_locks():
    tok = await fresh_on()
    assert await simlib.mcp_status(tok) == 200
    p = simlib.csb("panic", "--yes", "--keep-tunnel-credential")  # drills keep the credential (rotating it needs real Cloudflare)
    assert p.returncode == 0, p.stdout + p.stderr
    assert await simlib.mcp_status(tok) != 200, "token survived panic"
    assert executor_call(EXEC_PROBE).stdout.startswith("ERR"), "executor still answering after panic"
    p = simlib.csb("on")
    assert p.returncode != 0, "csb on must refuse while panic-locked"
    sh("systemctl", "start", "csb-executor.socket")  # the owner restarts the units, then clears the lock (asks on the tty; --yes never skips)
    rc, out = pty_run(["csb", "on", "--clear-panic"], {r"\[y/N\]": lambda: "y"}, timeout=120)
    assert rc == 0, out[-500:]
    assert await simlib.mcp_status(tok) != 200, "a revoked grant must stay revoked"
    d = await simlib.dance()
    assert await simlib.mcp_status(d["access_token"]) == 200


async def s_target_untouched_by_everything():
    before = (SHARED / "target.state.before").read_text()
    after = target_state()
    assert before == after, f"target changed:\n--- before\n{before}\n--- after\n{after}"
    stray = [ln for ln in after.splitlines() if "csb" in ln.lower() and not ln.startswith("absent ")]
    assert not stray and "PRESENT" not in after, stray


SCENARIOS = [s_unauthenticated_401, s_executor_refuses_when_off, s_on_and_oauth_totp_dance_no_consent,
             s_setup_check_green_once_a_client_is_authorized, s_read_and_exec_run_without_approval_in_mode_none,
             s_alias_outside_allowlist_refused, s_approval_mode_writes_needs_cli_approve, s_approval_mode_all_gates_reads_too,
             s_approval_deny_runs_nothing, s_off_revokes_grants_and_takes_the_tunnel_down, s_idle_auto_off_revokes,
             s_daemon_user_cannot_read_the_owner_key_or_switch_the_executor_on, s_panic_revokes_stops_executor_and_locks,
             s_target_untouched_by_everything]


def diag() -> None:
    for argv in (["csb", "doctor"], ["csb", "status"]):
        q = sh(*argv, check=False)
        print(f"--- {' '.join(argv)} rc={q.returncode}\n{q.stdout[-2500:]}{q.stderr[-1500:]}", flush=True)
    for f in list(pathlib.Path("/home/csb/.cache/fake-systemd").glob("*.log")) + list(pathlib.Path("/run/fake-systemd").glob("*.log")):
        print(f"--- {f}\n{f.read_text()[-3000:]}", flush=True)


async def main() -> int:
    ok = True
    try:
        await asyncio.wait_for(s_wizard_done(), 600)
        report("wizard_done", True)
    except BaseException as e:  # noqa: BLE001
        traceback.print_exc(file=sys.stdout)
        report("wizard_done", False, f"{type(e).__name__}: {e}")
        diag()
        print("DONE failed=1 total=1", flush=True)
        return 1
    for fn in SCENARIOS:
        name = fn.__name__[2:]
        try:
            await asyncio.wait_for(fn(), 400)
            report(name, True)
        except BaseException as e:  # noqa: BLE001
            ok = False
            traceback.print_exc(file=sys.stdout)
            report(name, False, f"{type(e).__name__}: {e}")
    failed = sum(1 for _, g in RESULTS if not g)
    print(f"DONE failed={failed} total={len(RESULTS)}", flush=True)
    return 0 if ok and not failed else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
