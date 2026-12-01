"""`csb migrate` e2e: a target left by the OLD gate/vault install (csb block among the owner's own lines, csb-gate, /etc/csb gate files) plus
local vault/plaintext artefacts of the service user. Asserts: non-csb target lines byte-identical, csb artefacts gone (target + local), config v2.
Prints `SCENARIO <name> PASS|FAIL`, `DONE failed=N total=M`."""
import hashlib
import os
import pathlib
import socket
import subprocess
import sys
import time
import tomllib
import traceback

CFGDIR = pathlib.Path("/home/csb/.config/csb")
STATE = pathlib.Path("/home/csb/.local/state/csb")
SHARED = pathlib.Path("/shared")
RESULTS: list[tuple[str, bool]] = []

V1 = """schema_version = 1
[server]
service_user = "csb"
port = 8765
[bridge]
idle_auto_off_minutes = 30
egress_check_url = "https://ip.example.invalid"
[auth]
provider = "builtin"
[auth.builtin]
totp_label = "csb-old"
totp_secret_file = "/home/csb/.local/state/csb/totp.secret"
store_path = "/home/csb/.local/state/csb/oauth.db"
require_cli_consent_for_new_client = true
session_max_age_days = 14
[tunnel]
provider = "cloudflare"
hostname = "csb-old.example.com"
name = "csb-old"
credentials_file = "/home/csb/.config/csb/tunnel-credentials.json"
[ssh]
key_path = "/home/csb/.local/state/csb/ssh/id_ed25519"
known_hosts_path = "/home/csb/.local/state/csb/ssh/known_hosts"
[vault]
dir = "/home/csb/.local/state/csb/vault"
runtime_dir = "/home/csb/.local/state/csb/run"
[ticket]
key_dir = "/home/csb/.local/state/csb/tickets"
[approval]
mode = "first_wins"
grant_channels = ["cli"]
[audit]
path = "/home/csb/.local/state/csb/audit.jsonl"
[aliases.web-old]
host = "sshd-legacy"
user = "root"
host_key_fingerprint = "SHA256:abc"
host_key = "ssh-ed25519 AAAA"
target_gate = true
read_patterns = ["ls /var/log/*"]
"""


def sh(*argv: str, check: bool = True) -> subprocess.CompletedProcess:
    p = subprocess.run(argv, capture_output=True, text=True, timeout=180, check=False)
    if check and p.returncode:
        raise AssertionError(f"{' '.join(argv)} -> {p.returncode}: {(p.stderr or p.stdout)[-600:]}")
    return p


def wait_file(p: str, t: int = 120) -> None:
    for _ in range(t):
        if pathlib.Path(p).is_file() and pathlib.Path(p).stat().st_size:
            return
        time.sleep(1)
    raise AssertionError(f"timeout waiting for {p}")


def probe() -> None:
    (SHARED / "legacy.after").unlink(missing_ok=True)
    (SHARED / "legacy.probe").touch()
    wait_file("/shared/legacy.after", 30)


def tree_hash() -> str:
    h = hashlib.sha256()
    for root in ("/home/csb", "/etc/csb"):
        for p in sorted(pathlib.Path(root).rglob("*")):
            h.update(str(p).encode())
            if p.is_file() and not p.is_symlink():
                h.update(p.read_bytes())
    return h.hexdigest()


def seed() -> None:
    wait_file("/shared/host_key.legacy.pub")
    ssh = pathlib.Path("/root/.ssh")
    ssh.mkdir(mode=0o700, exist_ok=True)
    sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "owner@e2e", "-f", str(ssh / "id_ed25519"))
    (SHARED / "owner_key.pub.tmp").write_text((ssh / "id_ed25519.pub").read_text())
    (SHARED / "owner_key.pub.tmp").chmod(0o644)
    (SHARED / "owner_key.pub.tmp").replace(SHARED / "owner_key.pub")
    (ssh / "config").write_text("Host web-old\n  HostName sshd-legacy\n  User root\n  IdentityFile ~/.ssh/id_ed25519\n")
    hk = " ".join((SHARED / "host_key.legacy.pub").read_text().split()[:2])
    (ssh / "known_hosts").write_text(f"sshd-legacy {hk}\n")
    wait_file("/shared/legacy.expected")
    sh("useradd", "-m", "-s", "/bin/sh", "csb")
    for d in (STATE / "ssh", STATE / "vault", STATE / "tickets", STATE / "run", CFGDIR):
        d.mkdir(parents=True, exist_ok=True)
    (CFGDIR / "config.toml").write_text(V1)
    (STATE / "vault" / "vault.json").write_text("{}")
    (STATE / "ssh" / "id_ed25519").write_text("-----BEGIN OPENSSH PRIVATE KEY-----\nx\n")
    (STATE / "ssh" / "id_ed25519.pub").write_text("ssh-ed25519 AAAA bridge")
    (STATE / "tickets" / "web-old.key").write_text("deadbeef")
    (STATE / "totp.secret").write_text("OLDSEED")
    (STATE / "csb-totp.png").write_bytes(b"png")
    (CFGDIR / "tunnel-credentials.json").write_text('{"AccountTag":"a","TunnelID":"5f1c1c1c-0000-4000-8000-000000000001","TunnelSecret":"cw=="}')
    sock = socket.socket(socket.AF_UNIX)
    sock.bind(str(STATE / "run" / "agent.sock"))
    sock.close()
    sh("chown", "-R", "csb:csb", "/home/csb")
    for f in (CFGDIR / "tunnel-credentials.json", STATE / "ssh" / "id_ed25519", STATE / "totp.secret"):
        f.chmod(0o600)
    # the old service's grants database (schema created by the real store)
    sh("setpriv", "--reuid=csb", "--regid=csb", "--init-groups", "python", "-c",
       "import asyncio\nfrom datetime import UTC, datetime\nfrom csb.adapters.oauth_store_sqlite import SqliteOAuthStore\n"
       "asyncio.run(SqliteOAuthStore('/home/csb/.local/state/csb/oauth.db').revoke_all('cli', datetime.now(UTC)))")
    pathlib.Path("/etc/csb").mkdir(exist_ok=True)
    pathlib.Path("/etc/csb/config-path").write_text(str(CFGDIR / "config.toml") + "\n")


def report(name: str, ok: bool, detail: str = "") -> bool:
    RESULTS.append((name, ok))
    print(f"SCENARIO {name} {'PASS' if ok else 'FAIL'} {detail}", flush=True)
    return ok


def run(name, fn) -> None:
    try:
        fn()
        report(name, True)
    except BaseException as e:  # noqa: BLE001
        traceback.print_exc(file=sys.stdout)
        report(name, False, f"{type(e).__name__}: {e}")


def dry_run_changes_nothing() -> None:
    before = tree_hash()
    p = sh("csb", "migrate", "--dry-run", "--owner", "root", check=False)
    print("DRYRUN", p.returncode, p.stdout[-1500:], p.stderr[-1500:], flush=True)
    assert p.returncode == 0, p.stdout[-600:] + p.stderr[-600:]
    assert tree_hash() == before, "dry run modified local files"
    probe()
    assert (SHARED / "legacy.after").read_text().count("PRESENT") == 4, "dry run touched the target"


def migrate_cleans_everything() -> None:
    p = sh("csb", "--yes", "migrate", "--owner", "root", "--service-user", "csb", check=False)
    print((p.stdout + p.stderr)[-3000:], flush=True)
    assert p.returncode == 0, p.stdout[-800:] + p.stderr[-800:]


def target_non_csb_lines_identical() -> None:
    probe()
    after = (SHARED / "legacy.ak.after").read_bytes()
    expected = (SHARED / "legacy.expected").read_bytes()
    assert after == expected, f"authorized_keys differs:\n{after!r}\n!=\n{expected!r}"
    st = (SHARED / "legacy.after").read_text()
    assert "PRESENT" not in st, st
    assert any("csb-migrate-bak" in ln for ln in st.splitlines()), "backup of authorized_keys not kept on the target"


def local_artefacts_gone() -> None:
    gone = [STATE / "vault", STATE / "ssh" / "id_ed25519", STATE / "ssh" / "id_ed25519.pub", STATE / "tickets", STATE / "totp.secret",
            STATE / "csb-totp.png", STATE / "run" / "agent.sock", CFGDIR / "tunnel-credentials.json", CFGDIR / "config.toml"]
    left = [str(p) for p in gone if os.path.lexists(p)]
    assert not left, left


def config_is_v2_and_valid() -> None:
    cfgp = pathlib.Path("/etc/csb/config.toml")
    st = cfgp.stat()
    assert st.st_uid == 0 and not st.st_mode & 0o022, oct(st.st_mode)
    raw = tomllib.loads(cfgp.read_text())
    assert raw["schema_version"] == 2 and raw["executor"]["owner"] == "root" and "web-old" in raw["aliases"], raw
    sh("python", "-c", "import tomllib;from csb.config.schema import Config;"
       "c=Config.model_validate(tomllib.load(open('/etc/csb/config.toml','rb')));assert c.schema_version==2")
    assert "vault" not in raw and "ticket" not in raw
    assert (pathlib.Path("/etc/csb/config.toml.v1.bak").exists() or list(CFGDIR.glob("*.v1.bak")) or list(pathlib.Path("/etc/csb").glob("*.v1.bak"))), "v1 backup missing"
    cred = STATE / "tunnel-credentials.json"
    assert cred.exists() and cred.stat().st_mode & 0o777 == 0o600 and cred.owner() == "csb", "credential not moved to the state dir"


def second_run_is_a_noop() -> None:
    before = tree_hash()
    p = sh("csb", "--yes", "migrate", "--owner", "root", "--service-user", "csb", check=False)
    assert p.returncode == 0, p.stdout[-600:] + p.stderr[-600:]
    assert tree_hash() == before


def main() -> int:
    try:
        seed()
    except BaseException as e:  # noqa: BLE001
        traceback.print_exc(file=sys.stdout)
        print(f"SCENARIO seed FAIL {e}\nDONE failed=1 total=1", flush=True)
        return 1
    run("dry_run_changes_nothing", dry_run_changes_nothing)
    run("migrate_cleans_everything", migrate_cleans_everything)
    run("target_non_csb_lines_identical", target_non_csb_lines_identical)
    run("local_artefacts_gone", local_artefacts_gone)
    run("config_is_v2_and_valid", config_is_v2_and_valid)
    run("second_run_is_a_noop", second_run_is_a_noop)
    failed = sum(1 for _, g in RESULTS if not g)
    print(f"DONE failed={failed} total={len(RESULTS)}", flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
