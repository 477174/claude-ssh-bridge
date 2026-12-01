"""`HostProbe` adapter: read-only detectors for `csb setup`. Never mutates the host; argv only (no shell), always with timeouts.

Owner = the human whose ssh config/known_hosts are consulted (SUDO_USER when running as root via sudo). Root's
~/.cloudflared is only READ (cert.pem, tunnel credentials)."""
from __future__ import annotations

import base64
import glob
import json
import os
import pwd
import re
import shutil
import subprocess
from collections.abc import Callable, Sequence
from pathlib import Path

import httpx

from csb.adapters import wsl
from csb.adapters.egress_ip import EgressIp
from csb.adapters.root_checks import setpriv_argv
from csb.adapters.ssh_config_resolver import parse_g
from csb.adapters.ssh_openssh import ALIAS_RE
from csb.config.schema import DEFAULT_EGRESS_CHECK_URL
from csb.errors import SetupBlockedError, SshError
from csb.ports import CloudflaredInfo, HostKeyCheck

from csb.adapters.daemon_control import run_sync

_T = 10
_VERSION_RE = re.compile(r"(\d{4}\.\d+\.\d+)")
_CF_API = "https://api.cloudflare.com/client/v4"
_LATEST_URL = "https://api.github.com/repos/cloudflare/cloudflared/releases/latest"
_PEM_RE = re.compile(r"-----BEGIN ARGO TUNNEL TOKEN-----\s*(.*?)\s*-----END ARGO TUNNEL TOKEN-----", re.S)
Run = Callable[[list[str], bytes | None], tuple[int, str, str]]

def _run(argv: list[str], stdin: bytes | None = None) -> tuple[int, str, str]:
    try:
        p = subprocess.run(argv, input=stdin, capture_output=True, timeout=_T * 3, check=False)  # noqa: S603 - argv, no shell
    except FileNotFoundError:
        return 127, "", f"{argv[0]}: not found"
    except subprocess.TimeoutExpired:
        return 124, "", f"{argv[0]}: timeout"
    return p.returncode, p.stdout.decode(errors="replace"), p.stderr.decode(errors="replace")

def parse_cert_pem(text: str) -> dict[str, str] | None:
    """cert.pem -> {zoneID, accountID, apiToken} (the 'ARGO TUNNEL TOKEN' block is base64 JSON), else None."""
    m = _PEM_RE.search(text)
    if not m:
        return None
    try:
        d = json.loads(base64.b64decode("".join(m.group(1).split())))
    except (ValueError, TypeError):
        return None
    return {k: str(v) for k, v in d.items() if isinstance(v, str)} if isinstance(d, dict) else None

def parse_tunnel_list(text: str, creds_dir: Path) -> tuple[tuple[str, str, Path | None], ...]:
    """`cloudflared tunnel list --output json` -> (name, id, credentials file or None); deleted tunnels dropped."""
    try:
        rows = json.loads(text) or []
    except ValueError:
        return ()
    out = []
    for r in rows if isinstance(rows, list) else []:
        if not isinstance(r, dict) or r.get("deleted_at") not in (None, "", "0001-01-01T00:00:00Z"):
            continue
        tid, name = str(r.get("id", "")), str(r.get("name", ""))
        if tid and name:
            cred = creds_dir / f"{tid}.json"
            out.append((name, tid, cred if cred.is_file() else None))
    return tuple(out)

def ssh_host_names(config: Path, _seen: set[Path] | None = None) -> list[str]:
    """Concrete `Host` names (no wildcard / negation) of an ssh config, following `Include` (relative to ~/.ssh)."""
    seen = _seen if _seen is not None else set()
    try:
        real = config.resolve()
        if real in seen:
            return []
        seen.add(real)
        lines = config.read_text(errors="replace").splitlines()
    except OSError:
        return []
    names: list[str] = []
    for ln in lines:
        parts = ln.split("#", 1)[0].split()
        if len(parts) < 2:
            continue
        kw = parts[0].lower()
        if kw == "host":
            names += [h for h in parts[1:] if not re.search(r"[*?!]", h) and ALIAS_RE.fullmatch(h)]
        elif kw == "include":
            for pat in parts[1:]:
                p = pat if os.path.isabs(pat) else str(config.parent / pat)
                for f in sorted(glob.glob(os.path.expanduser(p))):
                    names += ssh_host_names(Path(f), seen)
    return list(dict.fromkeys(names))

def _key_pairs(lines: str) -> set[tuple[str, str]]:
    """(type, base64 blob) of every public-key line (known_hosts / keyscan format; marker/host fields skipped)."""
    out = set()
    for ln in lines.splitlines():
        if ln.startswith("#"):
            continue
        f = ln.split()
        for i in range(len(f) - 1):
            if re.fullmatch(r"(ssh|ecdsa|sk)-[a-z0-9@.-]+|ecdsa-sha2-[a-z0-9]+", f[i]):
                out.add((f[i], f[i + 1]))
                break
    return out

class SystemHostProbe:
    def __init__(self, *, owner_home: Path | None = None, service_user: str = "csb", run: Run = _run,
                 http: httpx.Client | None = None, root_home: Path | None = None, ssh_bin: str = "ssh") -> None:
        if owner_home is None:
            su = os.environ.get("SUDO_USER")
            try:
                owner_home = Path(pwd.getpwnam(su).pw_dir) if os.geteuid() == 0 and su and su != "root" else Path.home()
            except KeyError:
                owner_home = Path.home()
        self._home, self._user, self._run, self._http = owner_home, service_user, run, http
        self._root_home = root_home or Path(pwd.getpwuid(0).pw_dir)
        self._ssh = ssh_bin

    # ---- cloudflared ----
    def _client(self) -> httpx.Client:
        return self._http or httpx.Client(timeout=5.0, follow_redirects=False)

    def _cert(self) -> Path | None:
        p = self._root_home / ".cloudflared" / "cert.pem"
        return p if p.is_file() else None

    def _latest(self) -> str | None:
        try:
            r = self._client().get(_LATEST_URL, headers={"Accept": "application/vnd.github+json"})
            r.raise_for_status()
            m = _VERSION_RE.search(str(r.json().get("tag_name", "")))
            return m.group(1) if m else None
        except (httpx.HTTPError, ValueError, AttributeError):
            return None

    def _zones(self, cert: Path) -> tuple[str, ...]:
        """Zone names reachable with cert.pem's token, the cert's own zone first. Offline/denied => (). The token is never logged."""
        info = parse_cert_pem(cert.read_text(errors="replace"))
        if not info or not info.get("apiToken"):
            return ()
        h = {"Authorization": f"Bearer {info['apiToken']}"}
        names: list[str] = []
        try:
            c = self._client()
            if info.get("zoneID") and re.fullmatch(r"[0-9a-f]{32}", info["zoneID"]):
                r = c.get(f"{_CF_API}/zones/{info['zoneID']}", headers=h)
                if r.is_success and r.json().get("result", {}).get("name"):
                    names.append(str(r.json()["result"]["name"]))
            r = c.get(f"{_CF_API}/zones", params={"per_page": 50, "status": "active"}, headers=h)
            if r.is_success:
                names += [str(z["name"]) for z in r.json().get("result", []) if isinstance(z, dict) and z.get("name")]
        except (httpx.HTTPError, ValueError, AttributeError):
            pass
        return tuple(dict.fromkeys(names))

    def zone_ambiguous(self) -> bool:
        """True when cert.pem reaches more than one zone (the wizard then asks instead of taking the first)."""
        cert = self._cert()
        return cert is not None and len(self._zones(cert)) > 1

    def cloudflared(self) -> CloudflaredInfo:
        binary = shutil.which("cloudflared")
        version = None
        if binary:
            rc, out, err = self._run([binary, "--version"], None)
            m = _VERSION_RE.search(out + err) if rc == 0 else None
            version = m.group(1) if m else None
        cert = self._cert()
        tunnels: tuple[tuple[str, str, Path | None], ...] = ()
        if binary and cert:
            rc, out, _e = self._run([binary, "--origincert", str(cert), "tunnel", "list", "--output", "json"], None)
            if rc == 0:
                tunnels = parse_tunnel_list(out, self._root_home / ".cloudflared")
        return CloudflaredInfo(binary=binary, version=version, latest=self._latest(), cert_pem=cert,
                               zones=self._zones(cert) if cert else (), tunnels=tunnels)

    # ---- network ----
    async def egress_ip(self) -> str | None:
        ip, _why = await EgressIp._probe(DEFAULT_EGRESS_CHECK_URL)  # noqa: SLF001 - one-shot probe, no cache needed
        return ip

    # ---- ssh ----
    def _cfg(self) -> list[str]:
        f = self._home / ".ssh" / "config"
        return ["-F", str(f)] if f.is_file() else ["-F", "none"]

    def _ssh_g(self, alias: str) -> str:
        if not ALIAS_RE.fullmatch(alias) or alias.startswith("-"):
            raise SshError(f"invalid alias {alias!r}")
        rc, out, err = self._run([self._ssh, *self._cfg(), "-G", "--", alias], None)
        if rc != 0:
            raise SshError(f"ssh -G {alias} failed: {err.strip()[:200]}", missing_binary=rc == 127)
        return out

    async def ssh_aliases(self) -> Sequence[str]:
        f = self._home / ".ssh" / "config"
        ok = []
        for a in ssh_host_names(f):
            try:
                parse_g(self._ssh_g(a))
            except SshError:
                continue
            ok.append(a)
        return ok

    def _known_hosts_files(self, g_text: str) -> list[str]:
        kh = next((ln.split(None, 1)[1].split() for ln in g_text.splitlines() if ln.startswith("userknownhostsfile ")), [])
        files = [os.path.expanduser(p.replace("~", str(self._home), 1) if p.startswith("~") else p) for p in kh] or [str(self._home / ".ssh" / "known_hosts")]
        files.append("/etc/ssh/ssh_known_hosts")
        return [f for f in dict.fromkeys(files) if Path(f).is_file()]

    async def host_key(self, alias: str) -> HostKeyCheck:
        g = self._ssh_g(alias)
        cfg = parse_g(g)
        host = cfg.hostname or alias
        needle = host if cfg.port == 22 else f"[{host}]:{cfg.port}"
        rc, scan, err = self._run(["ssh-keyscan", "-T", "5", "-p", str(cfg.port), "-t", "ed25519,ecdsa,rsa", "--", host], None)
        pairs = _key_pairs(scan)
        if rc != 0 or not pairs:
            raise SetupBlockedError(f"cannot scan the host key of {alias}: {err.strip()[:160] or 'no key returned'}", step="hostkeys",
                                    fix_hint=f"check that {alias} is reachable directly on {host}:{cfg.port} (ssh-keyscan; a ProxyJump-only host cannot be scanned)")
        scanned = sorted(pairs, key=lambda p: ("ssh-ed25519", "ecdsa", "ssh-rsa").index(p[0]) if p[0] in ("ssh-ed25519", "ssh-rsa") else 1)[0]
        known: set[tuple[str, str]] = set()
        for kf in self._known_hosts_files(g):
            known |= _key_pairs(self._run(["ssh-keygen", "-F", needle, "-f", kf], None)[1])
        rc, fp_out, _e = self._run(["ssh-keygen", "-lf", "-"], f"{host} {scanned[0]} {scanned[1]}\n".encode())
        fp = next((t for t in fp_out.split() if t.startswith("SHA256:")), "") if rc == 0 else ""
        if scanned in known or (known & pairs):
            status = "match"
        elif any(t == scanned[0] for t, _b in known):
            status = "mismatch"
        else:
            status = "mismatch" if known else "unknown"
        return HostKeyCheck(alias=alias, fingerprint=fp, status=status)  # type: ignore[arg-type]

    # ---- platform ----
    def is_wsl(self) -> bool:
        return wsl.is_wsl()

    def mnt_writable_exposed(self) -> bool:
        mnt = Path("/mnt/c")
        if not wsl.is_wsl() or not mnt.is_dir():
            return False
        try:
            pw = pwd.getpwnam(self._user)
        except KeyError:
            return bool(mnt.stat().st_mode & 0o002)  # user not created yet: would 'other' be able to write?
        return self._run(setpriv_argv(str(pw.pw_uid), "test", "-w", str(mnt)), None)[0] == 0
