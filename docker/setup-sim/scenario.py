"""`csb setup --yes` end to end in a container (root), against an administered sshd target.
Prints `SETUP_SCENARIO <name> PASS|FAIL <detail>`; exit 0 iff all pass. Stand-ins (docker/setup-sim/shims): systemctl, loginctl, cloudflared."""
import asyncio
import base64
import json
import os
import pathlib
import pty
import re
import secrets
import select
import subprocess
import sys
import time
import traceback

sys.path.insert(0, "/app/docker/mcp-sim")
CFG = "/etc/csb/config.toml"
HOST = "csb.e2e.test"
SHARED = pathlib.Path("/shared")
PASSPHRASE = secrets.token_urlsafe(24)
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def sh(*argv: str, check: bool = True, **env: str) -> subprocess.CompletedProcess:
    p = subprocess.run(argv, capture_output=True, text=True, timeout=120, check=False, env={**os.environ, **env})
    if check and p.returncode:
        raise AssertionError(f"{' '.join(argv)} -> {p.returncode}: {(p.stderr or p.stdout)[-500:]}")
    return p


def wait_file(p: str, t: int = 120) -> None:
    for _ in range(t):
        if pathlib.Path(p).is_file() and pathlib.Path(p).stat().st_size:
            return
        time.sleep(1)
    raise AssertionError(f"timeout waiting for {p}")


def prepare_owner() -> None:
    """Root plays the owner: ssh access to the target (key + config + known host), a cloudflared login + an existing tunnel."""
    wait_file("/shared/ca.pem")
    wait_file("/shared/host_key.admin.pub")
    ssh = pathlib.Path("/root/.ssh")
    ssh.mkdir(mode=0o700, exist_ok=True)
    sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "owner@e2e", "-f", str(ssh / "id_ed25519"))
    pub = (ssh / "id_ed25519.pub").read_text()
    tmp = SHARED / "admin_key.pub.tmp"
    tmp.write_text(pub)
    tmp.chmod(0o644)
    tmp.replace(SHARED / "admin_key.pub")
    (ssh / "config").write_text("Host web\n  HostName sshd-admin\n  User root\n  IdentityFile ~/.ssh/id_ed25519\n")
    hk = " ".join((SHARED / "host_key.admin.pub").read_text().split()[:2])
    (ssh / "known_hosts").write_text(f"sshd-admin {hk}\n")
    cf = pathlib.Path("/root/.cloudflared")
    cf.mkdir(mode=0o700, exist_ok=True)
    (cf / "cert.pem").write_text("-----BEGIN ARGO TUNNEL TOKEN-----\ne30=\n-----END ARGO TUNNEL TOKEN-----\n")
    tid = "5f1c1c1c-0000-4000-8000-000000000001"
    (cf / f"{tid}.json").write_text(json.dumps({"AccountTag": "a" * 32, "TunnelID": tid, "TunnelSecret": base64.b64encode(b"s" * 32).decode()}))
    (cf / f"{tid}.json").chmod(0o600)
    p = SHARED / "passphrase"
    p.write_text(PASSPHRASE)
    p.chmod(0o600)


def hotp(b32: str, step: int) -> str:
    import hashlib
    import hmac
    import struct
    d = hmac.new(base64.b32decode(b32), struct.pack(">Q", step), hashlib.sha1).digest()
    o = d[-1] & 15
    return f"{(struct.unpack('>I', d[o:o + 4])[0] & 0x7FFFFFFF) % 10**6:06d}"


def pty_run(argv: list[str], on_prompt: dict, timeout: float = 900) -> tuple[int, str]:
    """Run on a pty; when a regex of `on_prompt` appears in the (unread) output, send its return value + newline."""
    pid, fd = pty.fork()
    if pid == 0:
        os.environ.update(NO_COLOR="1", TERM="dumb", COLUMNS="140")
        os.execvp(argv[0], argv)
    out, pos, end = "", 0, time.time() + timeout
    while time.time() < end:
        r, _, _ = select.select([fd], [], [], 0.3)
        if r:
            try:
                d = os.read(fd, 4096)
            except OSError:
                break
            if not d:
                break
            out += ANSI.sub("", d.decode(errors="replace")).replace("\r", "")
        for rx, fn in on_prompt.items():
            m = re.compile(rx).search(out, pos)
            if m:
                pos = max(pos, m.end())
                v = fn()
                if v is not None:
                    os.write(fd, (v + "\n").encode())
    else:
        os.kill(pid, 9)
    _, st = os.waitpid(pid, 0)
    os.close(fd)
    for secret in (PASSPHRASE,):
        out = out.replace(secret, "***")
    return os.waitstatus_to_exitcode(st), out


_totp: dict[str, str] = {}


def enrol_like_an_authenticator() -> None:
    """The wizard shows the QR on the terminal only; the sim plays the authenticator by re-enrolling out of band (the daemon accepts the newest pending secret)."""
    p = sh("setpriv", "--reuid=csb", "--regid=csb", "--init-groups", "csb", "--config", CFG, "--json", "auth", "totp", "enroll", "--show-secret", HOME="/home/csb")
    b32 = json.loads(p.stdout.strip().splitlines()[-1])["data"]["secret_b32"]
    _totp["b32"] = b32
    (SHARED / "totp.b32").write_text(b32)


def totp_code() -> str:
    return hotp(_totp["b32"], int(time.time() // 30) - 1)  # previous step: the login later uses a newer one (replay guard)


WIZARD = ["csb", "setup", "--yes", "--aliases", "web", "--hostname", HOST, "--skip-consent", "--service-user", "csb"]


def wizard() -> tuple[int, str]:
    prompts = {r"Choose the unlock passphrase: ": lambda: PASSPHRASE, r"Choose the unlock passphrase \(again\): ": lambda: PASSPHRASE,
               r"Scan with your authenticator app": enrol_like_an_authenticator,
               r"\(6 digits\): ": totp_code}
    return pty_run(WIZARD, prompts)


async def exec_via_bridge() -> None:
    os.environ.update(CSB_CONFIG=CFG, HOME="/home/csb")  # the sim runs `csb` as the service user from here on
    import sim
    rc, out = sim.csb_on()  # daily path: `csb on` (passphrase on the tty)
    assert rc == 0, out[-600:]
    tok = (await sim.dance())["access_token"]
    async with sim.Client(sim.Decider("approve"), tok=tok) as c:
        r = await sim.with_cli_approval(c, "ssh_exec", alias="web", argv=["echo", "setup-wizard-ok"], reason="setup e2e")
        assert not r.is_error and "setup-wizard-ok" in r.text, r.text


def report(name: str, ok: bool, detail: str = "") -> bool:
    print(f"SETUP_SCENARIO {name} {'PASS' if ok else 'FAIL'} {detail}", flush=True)
    return ok


def main() -> int:
    good = True
    prepare_owner()
    rc, out = wizard()
    print(out[-6000:], flush=True)
    good &= report("wizard_done", rc == 0 and "doctor: done" in out, f"rc={rc}")
    if not good:
        for argv in (["csb", "--config", CFG, "doctor"], ["setpriv", "--reuid=csb", "--regid=csb", "--init-groups", "csb", "--config", CFG, "status"]):
            q = sh(*argv, check=False, HOME="/home/csb" if argv[0] == "setpriv" else "/root")
            print(f"--- {' '.join(argv)} rc={q.returncode}\n{q.stdout[-2500:]}{q.stderr[-1500:]}", flush=True)
        for f in pathlib.Path("/home/csb/.cache/fake-systemd").glob("*.log"):
            print(f"--- {f}\n{f.read_text()[-3000:]}", flush=True)
        return 1
    try:
        asyncio.run(asyncio.wait_for(exec_via_bridge(), 300))
        good &= report("exec_via_bridge", True)
    except BaseException as e:  # noqa: BLE001
        traceback.print_exc(file=sys.stdout)
        good &= report("exec_via_bridge", False, f"{type(e).__name__}: {e}")
    # a client is authorized now: --check is green and a second full run changes nothing (and asks nothing)
    p = sh("csb", "setup", "--check", "--service-user", "csb", check=False)
    good &= report("second_run_check", p.returncode == 0, (p.stdout + p.stderr)[-600:])
    rc2, out2 = pty_run(WIZARD, {})
    good &= report("second_run_noop", rc2 == 0 and "(changed)" not in out2 and "passphrase" not in out2, f"rc={rc2} {out2[-600:]}")
    print(f"DONE ok={good}", flush=True)
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
