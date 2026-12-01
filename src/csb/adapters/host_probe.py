"""`HostProbe` adapter: read-only detectors for `csb setup`. Never mutates the host; argv only (no shell), always with timeouts.

Owner = the human whose ssh config/known_hosts are consulted (SUDO_USER when running as root via sudo). Root's
~/.cloudflared is only READ (cert.pem, tunnel credentials)."""
from __future__ import annotations

import asyncio
import base64
import glob
import json
import os
import pwd
import re
import shutil
import socket
import stat
import subprocess
import tomllib
from collections.abc import Callable, Sequence
from pathlib import Path

import httpx

from csb.adapters import root_checks as rc_mod
from csb.adapters import wsl
from csb.adapters.daemon_control import SocketDaemonControl, run_sync
from csb.adapters.egress_ip import EgressIp
from csb.adapters.process_supervisor import run_argv
from csb.adapters.root_checks import setpriv_argv
from csb.adapters.ssh_config_resolver import parse_g
from csb.adapters.ssh_openssh import ALIAS_RE
from csb.config.loader import SYSTEM_INSTALL_META, read_config_pointer, read_install_exe
from csb.config.schema import DEFAULT_EGRESS_CHECK_URL, SYSTEM_CONFIG_POINTER, Config
from csb.errors import CsbError, SetupBlockedError, SshError
from csb.ports import CloudflaredInfo, ConfigState, HostKeyCheck

_T = 10
_VERSION_RE = re.compile(r"(\d{4}\.\d+\.\d+)")
_CF_API = "https://api.cloudflare.com/client/v4"
_LATEST_URL = "https://api.github.com/repos/cloudflare/cloudflared/releases/latest"
_PEM_RE = re.compile(r"-----BEGIN ARGO TUNNEL TOKEN-----\s*(.*?)\s*-----END ARGO TUNNEL TOKEN-----", re.DOTALL)
Run = Callable[[list[str], bytes | None], tuple[int, str, str]]

def _run(argv: list[str], stdin: bytes | None = None) -> tuple[int, str, str]:
    try:
        p = subprocess.run(argv, input=stdin, capture_output=True, timeout=_T * 3, check=False)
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
            if any(h.startswith("!") for h in parts[1:]):
                continue  # `Host d !n`: conditional pattern list, not a plain alias to offer
            names += [h for h in parts[1:] if not re.search(r"[*?]", h) and ALIAS_RE.fullmatch(h)]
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

def _preferred(pairs: set[tuple[str, str]]) -> tuple[str, str]:
    return min(pairs, key=lambda p: ("ssh-ed25519", "ecdsa", "ssh-rsa").index(p[0]) if p[0] in ("ssh-ed25519", "ssh-rsa") else 1)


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
        ip, _why = await EgressIp._probe(DEFAULT_EGRESS_CHECK_URL)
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
        scanned = _preferred(pairs)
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

    def key_line(self, alias: str) -> str:
        """The "<type> <base64>" the host-key check scanned (what config pins as host_key)."""
        cfg = parse_g(self._ssh_g(alias))
        host = cfg.hostname or alias
        rc, scan, err = self._run(["ssh-keyscan", "-T", "5", "-p", str(cfg.port), "-t", "ed25519,ecdsa,rsa", "--", host], None)
        pairs = _key_pairs(scan)
        if rc != 0 or not pairs:
            raise SetupBlockedError(f"cannot scan the host key of {alias}: {err.strip()[:160] or 'no key returned'}", step="hostkeys",
                                    fix_hint=f"check that {alias} is reachable directly on {host}:{cfg.port}")
        t, b = _preferred(pairs)
        return f"{t} {b}"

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


def _csb_version() -> str:
    from importlib.metadata import PackageNotFoundError, version
    try:
        return version("csb")
    except PackageNotFoundError:
        return ""


class SystemSetupHost:
    """`SetupHost` port (Amendment 11). Read-only detectors + the few acting calls. Heavy flows are delegated to the INSTALLED csb CLI
    (root => it delegates to the service user itself): `target plan|status|install`, `alias test`, `doctor`. Daemon state via control ops."""

    def __init__(self, config_path: Path, *, probe: SystemHostProbe, daemon: SocketDaemonControl, meta: Path = Path(SYSTEM_INSTALL_META),
                 pointer: Path = Path(SYSTEM_CONFIG_POINTER), run: Run = _run, cli_timeout_s: float = 300.0) -> None:
        self._cfgp, self._probe, self._dc, self._meta, self._ptr, self._run, self._cli_t = Path(config_path), probe, daemon, meta, pointer, run, cli_timeout_s

    # ---- helpers
    def _cfg_dict(self) -> dict[str, object]:
        try:
            return tomllib.loads(self._cfgp.read_text())
        except (OSError, ValueError):
            return {}

    def _user(self) -> str:
        return str(dict(self._cfg_dict().get("server") or {}).get("service_user", "csb"))  # type: ignore[call-overload]

    def _home(self, user: str) -> Path | None:
        try:
            return Path(pwd.getpwnam(user).pw_dir)
        except KeyError:
            return None

    def _cli(self, *args: str, timeout_s: float | None = None) -> tuple[int, str, str]:
        exe = read_install_exe(self._meta) or shutil.which("csb")
        if exe is None:
            raise SetupBlockedError("csb executable not found", step="install", fix_hint="run the install step first")
        try:
            p = subprocess.run([exe, "--config", str(self._cfgp), "--json", *args], capture_output=True, timeout=timeout_s or self._cli_t,
                               check=False)
        except subprocess.TimeoutExpired:
            return 124, "", "timeout"
        return p.returncode, p.stdout.decode(errors="replace"), p.stderr.decode(errors="replace")

    @staticmethod
    def _data(out: str) -> object:
        try:
            d = json.loads(out.strip().splitlines()[-1])
        except (ValueError, IndexError):
            return None
        return d.get("data") if isinstance(d, dict) else None

    # ---- host
    def is_root(self) -> bool:
        return os.geteuid() == 0

    def missing_tools(self) -> Sequence[str]:
        need = [("systemd", "systemctl"), ("ssh", "ssh")]
        out = [n for n, b in need if shutil.which(b) is None]
        if not any(shutil.which(b) for b in ("uv", "python3")):
            out.append("uv/python")
        return out

    def owner_name(self) -> str:
        su = os.environ.get("SUDO_USER")
        return su if su and su != "root" else pwd.getpwuid(os.geteuid()).pw_name

    def service_user_exists(self, name: str) -> bool:
        try:
            pwd.getpwnam(name)
        except KeyError:
            return False
        return True

    def install_ok(self, user: str) -> bool:
        """Tree runnable by the service user + both pointers written. The pointer is checked by CONTENT, not via read_config_pointer:
        on a fresh host the install step runs before the config exists (the loader rightly refuses a pointer to a missing file)."""
        try:
            exe = read_install_exe(self._meta)
            st = os.lstat(self._ptr)
            ptr_ok = (stat.S_ISREG(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022
                      and self._ptr.read_text().strip() == str(self._cfgp))
        except (OSError, CsbError):
            return False
        if exe is None or not ptr_ok:
            return False
        try:
            pw = pwd.getpwnam(user)
        except KeyError:
            return False
        rc, out, _e = self._run(setpriv_argv(str(pw.pw_uid), exe, "--version"), None)
        v = _csb_version()
        return rc == 0 and (not v or v in out)

    def config_state(self, path: Path) -> ConfigState:
        try:
            text = Path(path).read_text()
        except FileNotFoundError:
            return ConfigState("absent")
        except OSError as e:
            return ConfigState("invalid", None, f"unreadable: {e.strerror}")
        try:
            cfg = Config.model_validate(tomllib.loads(text))
        except Exception as e:  # noqa: BLE001 - pydantic / toml errors: report the type only
            return ConfigState("invalid", None, type(e).__name__)
        if "example.com" in cfg.tunnel.hostname or "<" in text:
            return ConfigState("invalid", None, "placeholder values present")
        st = os.stat(path)
        gid = pwd.getpwnam(cfg.server.service_user).pw_gid if self.service_user_exists(cfg.server.service_user) else None
        if st.st_uid != 0 or stat.S_IMODE(st.st_mode) != 0o640 or (gid is not None and st.st_gid != gid):
            return ConfigState("bad_perms", None, f"owner/mode {st.st_uid}:{st.st_gid} {oct(stat.S_IMODE(st.st_mode))}, want root:{cfg.server.service_user} 0640")
        return ConfigState("ok", cfg)

    def creds_path(self, user: str, tunnel_name: str) -> Path:
        home = self._home(user) or Path("/home") / user
        raw = str(dict(self._cfg_dict().get("tunnel") or {}).get("credentials_file") or "")  # type: ignore[call-overload]
        if raw:  # an existing install keeps its own location
            return home / raw[2:] if raw.startswith("~/") else Path(raw)
        return home / ".local/state/csb/tunnel-credentials.json"

    def creds_present(self, user: str, tunnel_name: str) -> bool:
        vd = self._vault_dir()
        if vd is not None and (vd / "tunnel_credential.enc").is_file():  # migrated into the vault (plaintext shredded): done
            return True
        p = self.creds_path(user, tunnel_name)
        try:
            st = p.stat()
            return stat.S_IMODE(st.st_mode) == 0o600 and st.st_uid == pwd.getpwnam(user).pw_uid
        except (OSError, KeyError):
            return False

    def dns_routed(self, hostname: str) -> bool:
        try:
            return bool(socket.getaddrinfo(hostname, 443, proto=socket.IPPROTO_TCP))
        except OSError:
            return False

    def unit_ready(self) -> bool:
        user = self._user()
        home = self._home(user)
        if home is None:
            return False
        unit = home / ".config/systemd/user"
        return ((unit / "csb.service").is_file() and (unit / "default.target.wants/csb.service").exists()
                and Path(f"/var/lib/systemd/linger/{user}").exists())

    def harden_clean(self, *, allow_wsl_automount: bool) -> bool:
        exe, ptr = read_install_exe(self._meta), read_config_pointer(self._ptr)
        home = self._home(self._user())
        if exe is None or ptr is None or home is None:
            return False
        raw = str(dict(self._cfg_dict().get("audit") or {}).get("path") or Config.model_fields["audit"].default.path)  # type: ignore[call-overload]
        audit = home / raw[2:] if raw.startswith("~/") else Path(raw)
        rep = run_sync(rc_mod.harden(audit, ptr, exe, check=True, run=run_argv, confirm=lambda _p: False, wsl=None if allow_wsl_automount else False))
        segs = dict(rep.get("segments") or {})  # type: ignore[call-overload]
        return bool(rep.get("seal_units") and rep.get("pointer") and not rep.get("wsl_pending") and "unsealed" not in segs.values())

    # ---- vault / daemon
    def _vault_dir(self) -> Path | None:
        raw = str(dict(self._cfg_dict().get("vault") or {}).get("dir") or Config.model_fields["vault"].default.dir)  # type: ignore[call-overload]
        home = self._home(self._user())
        return None if home is None else (home / raw[2:] if raw.startswith("~/") else Path(raw))

    def vault_exists(self) -> bool:
        d = self._vault_dir()
        return d is not None and (d / "vault.json").is_file()

    def _daemon(self, op: str, args: dict[str, object] | None = None) -> object:
        return run_sync(self._dc.op(op, args))

    def keys_present(self) -> bool:
        try:
            return bool(dict(self._daemon("keys_ensure", {"check": True}) or {}).get("complete"))  # type: ignore[call-overload]
        except Exception:  # noqa: BLE001 - daemon down/locked: keys not verifiable => not present
            return False

    async def ensure_keys(self) -> None:
        await self._dc.op("keys_ensure", {})

    def totp_confirmed(self) -> bool:
        try:
            st = dict(self._daemon("status") or {})  # type: ignore[call-overload]
        except Exception:  # noqa: BLE001
            return False
        return bool(dict(st.get("auth") or {}).get("totp_confirmed"))

    async def host_key_line(self, alias: str) -> str:
        return await asyncio.to_thread(self._probe.key_line, alias)

    async def target_installed(self, alias: str) -> bool:
        rc, out, _e = await asyncio.to_thread(self._cli, "target", "status", alias, timeout_s=60)
        return rc == 0 and bool(dict(self._data(out) or {}).get("installed"))  # type: ignore[call-overload]

    async def target_plan(self, alias: str) -> str:
        rc, out, err = await asyncio.to_thread(self._cli, "target", "plan", alias, timeout_s=60)
        if rc != 0:
            raise SetupBlockedError(f"target plan for {alias} failed: {(err or out).strip()[-300:]}", step="targets", fix_hint=f"csb target plan {alias}")
        return str(dict(self._data(out) or {}).get("plan", ""))  # type: ignore[call-overload]

    async def install_target(self, alias: str) -> None:
        rc, _o, err = await asyncio.to_thread(self._cli, "target", "install", alias, "--yes")
        if rc != 0:
            raise SetupBlockedError(f"target install on {alias} failed: {(err or _o).strip()[-300:]}", step="targets",
                                    fix_hint=f"csb target install {alias}")

    async def alias_test(self, alias: str) -> bool:
        rc, _o, _e = await asyncio.to_thread(self._cli, "alias", "test", alias, timeout_s=120)
        return rc == 0

    async def bridge_on(self) -> None:
        await self._dc.op("on", {})

    async def has_grants(self) -> bool:
        try:
            st = dict(await self._dc.op("status") or {})
        except Exception:  # noqa: BLE001
            return False
        return int(dict(st.get("sessions") or {}).get("count", 0)) > 0

    async def doctor_failures(self) -> Sequence[str]:
        rc, out, _e = await asyncio.to_thread(self._cli, "doctor", timeout_s=120)
        d = dict(self._data(out) or {})  # type: ignore[call-overload]
        if not d:  # failed doctor prints {"ok": false, "data": {...}} as well
            try:
                d = dict(json.loads(out.strip().splitlines()[-1]).get("data") or {})
            except (ValueError, IndexError, AttributeError):
                return [] if rc == 0 else ["doctor did not run"]
        return [f'{c["name"]}: {c.get("detail", "")}' for c in d.get("checks", []) if c.get("status") == "FAIL"]
