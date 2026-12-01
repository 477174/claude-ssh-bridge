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
from csb.adapters.legacy_cleaner import find_old_config, scan_legacy
from csb.adapters.process_supervisor import run_argv
from csb.adapters.root_checks import setpriv_argv
from csb.config.loader import SYSTEM_INSTALL_META, read_config_pointer, read_install_exe
from csb.config.schema import SYSTEM_CONFIG_POINTER, Config
from csb.errors import CsbError
from csb.ports import CloudflaredInfo, ConfigState, ExecutorControl, LegacyInventory, SshExecutor

ALIAS_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$")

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

def hostkey_check_disabled(ssh_g: str) -> str | None:
    """`ssh -G` output -> why host-key checking is off for the alias (None = normal)."""
    kv = {k: v.strip().lower() for k, _, v in (ln.partition(" ") for ln in ssh_g.splitlines())}
    if kv.get("stricthostkeychecking") in ("no", "off", "false", "accept-new"):
        return f"StrictHostKeyChecking {kv['stricthostkeychecking']}"
    if kv.get("userknownhostsfile", "").split() == ["/dev/null"]:
        return "UserKnownHostsFile /dev/null"
    return None


class SystemHostProbe:
    def __init__(self, *, owner_home: Path | None = None, owner: str | None = None, service_user: str = "csb", run: Run = _run,
                 http: httpx.Client | None = None, root_home: Path | None = None, ssh_bin: str = "ssh") -> None:
        if owner_home is None:
            su = owner or os.environ.get("SUDO_USER")
            try:  # owner = --owner > SUDO_USER > the invoking user (root stays root)
                owner_home = Path(pwd.getpwnam(su).pw_dir) if su else Path.home()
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
        return None  # Amendment 13: egress pinning is gone (targets are never touched); kept for the port only

    # ---- ssh (the OWNER's own config) ----
    def _cfg(self) -> list[str]:
        f = self._home / ".ssh" / "config"
        return ["-F", str(f)] if f.is_file() else ["-F", "none"]

    def _resolves(self, alias: str) -> bool:
        if not ALIAS_RE.fullmatch(alias):
            return False
        return self._run([self._ssh, *self._cfg(), "-G", "--", alias], None)[0] == 0

    def hostkey_warnings(self, aliases: Sequence[str]) -> list[str]:
        out = []
        for a in aliases:
            rc, so, _e = self._run([self._ssh, *self._cfg(), "-G", "--", a], None) if ALIAS_RE.fullmatch(a) else (1, "", "")
            why = hostkey_check_disabled(so) if rc == 0 else None
            if why:
                out.append(f"{a}: {why}")
        return out

    async def ssh_aliases(self) -> Sequence[str]:
        """Concrete `Host` names of the owner's ssh config that `ssh -G` resolves (no wildcards)."""
        return [a for a in ssh_host_names(self._home / ".ssh" / "config") if self._resolves(a)]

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
    """`SetupHost` port (Amendment 13). Read-only detectors + the few acting calls (`alias_test`, `set_bridge`). Heavy flows are delegated to the
    INSTALLED csb CLI (`doctor`); the executor is reached through its own client (`ExecutorControl` + `SshExecutor`)."""

    def __init__(self, config_path: Path, *, probe: SystemHostProbe, daemon: SocketDaemonControl, executor: ExecutorControl,
                 ssh: SshExecutor, owner: str | None = None, meta: Path = Path(SYSTEM_INSTALL_META),
                 pointer: Path = Path(SYSTEM_CONFIG_POINTER), systemd_dir: Path = Path("/etc/systemd/system"),
                 linger_dir: Path = Path("/var/lib/systemd/linger"), run: Run = _run, cli_timeout_s: float = 300.0) -> None:
        self._cfgp, self._probe, self._dc, self._meta, self._ptr, self._run = Path(config_path), probe, daemon, meta, pointer, run
        self._cli_t, self._ex, self._ssh, self._owner, self._sysd = cli_timeout_s, executor, ssh, owner, systemd_dir
        self._linger = linger_dir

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

    def _state_dir(self, user: str) -> Path:
        return (self._home(user) or Path("/home") / user) / ".local" / "state" / "csb"

    def _cli(self, *args: str, timeout_s: float | None = None) -> tuple[int, str, str]:
        exe = read_install_exe(self._meta) or shutil.which("csb")
        if exe is None:
            return 127, "", "csb executable not found"
        try:
            p = subprocess.run([exe, "--config", str(self._cfgp), "--json", *args], capture_output=True, timeout=timeout_s or self._cli_t,
                               check=False)
        except subprocess.TimeoutExpired:
            return 124, "", "timeout"
        return p.returncode, p.stdout.decode(errors="replace"), p.stderr.decode(errors="replace")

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
        """--owner > SUDO_USER > the invoking user (root on a root-only machine)."""
        su = self._owner or os.environ.get("SUDO_USER")
        return su if su else pwd.getpwuid(os.geteuid()).pw_name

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
        """ok = valid schema 2, no placeholders, ROOT-owned file in a root-owned dir, root:<service group> 0640 (the executor refuses anything else)."""
        try:
            text = Path(path).read_text()
        except FileNotFoundError:
            return ConfigState("absent")
        except OSError as e:
            return ConfigState("invalid", None, f"unreadable: {e.strerror}")
        try:
            raw = tomllib.loads(text)
            if raw.get("schema_version") == 1 or "vault" in raw or "ticket" in raw:
                return ConfigState("invalid", None, "schema v1: run `sudo csb migrate`")
            cfg = Config.model_validate(raw)
        except Exception as e:  # noqa: BLE001 - pydantic / toml errors: report the type only
            return ConfigState("invalid", None, type(e).__name__)
        if "example.com" in cfg.tunnel.hostname or "<" in text:
            return ConfigState("invalid", None, "placeholder values present")
        st, dst = os.stat(path), os.stat(Path(path).parent)
        gid = pwd.getpwnam(cfg.server.service_user).pw_gid if self.service_user_exists(cfg.server.service_user) else None
        if st.st_uid != 0 or stat.S_IMODE(st.st_mode) != 0o640 or (gid is not None and st.st_gid != gid):
            return ConfigState("bad_perms", None, f"owner/mode {st.st_uid}:{st.st_gid} {oct(stat.S_IMODE(st.st_mode))}, want root:{cfg.server.service_user} 0640")
        if dst.st_uid != 0 or dst.st_mode & 0o022:
            return ConfigState("bad_perms", None, f"{Path(path).parent} must be root-owned and not group/other-writable")
        return ConfigState("ok", cfg)

    def creds_path(self, user: str, tunnel_name: str) -> Path:
        """<service user state dir>/tunnel-credentials.json (config `tunnel.credentials_file` is state-relative)."""
        raw = str(dict(self._cfg_dict().get("tunnel") or {}).get("credentials_file") or "tunnel-credentials.json")  # type: ignore[call-overload]
        p = Path(raw)
        return p if p.is_absolute() else self._state_dir(user) / p

    def creds_present(self, user: str, tunnel_name: str) -> bool:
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
        """Daemon user unit (+ enable, linger) AND the executor socket+service units installed and the socket enabled."""
        user = self._user()
        home = self._home(user)
        if home is None:
            return False
        unit = home / ".config/systemd/user"
        daemon = ((unit / "csb.service").is_file() and (unit / "default.target.wants/csb.service").exists()
                  and (self._linger / user).exists())
        executor = ((self._sysd / "csb-executor.socket").is_file() and (self._sysd / "csb-executor.service").is_file()
                    and (self._sysd / "sockets.target.wants/csb-executor.socket").exists())
        return daemon and executor

    def harden_clean(self, *, allow_wsl_automount: bool) -> bool:
        exe, ptr = read_install_exe(self._meta), read_config_pointer(self._ptr)
        home = self._home(self._user())
        if exe is None or ptr is None or home is None:
            return False
        raw = str(dict(self._cfg_dict().get("audit") or {}).get("path") or Config.model_fields["audit"].default.path)  # type: ignore[call-overload]
        audit = home / raw[2:] if raw.startswith("~/") else Path(raw) if raw.startswith("/") else self._state_dir(self._user()) / raw
        rep = run_sync(rc_mod.harden(audit, ptr, exe, check=True, run=run_argv, confirm=lambda _p: False, wsl=None if allow_wsl_automount else False))
        segs = dict(rep.get("segments") or {})  # type: ignore[call-overload]
        return bool(rep.get("seal_units") and rep.get("pointer") and not rep.get("wsl_pending") and "unsealed" not in segs.values())

    # ---- daemon / executor
    def _daemon(self, op: str, args: dict[str, object] | None = None) -> object:
        return run_sync(self._dc.op(op, args))

    def totp_confirmed(self) -> bool:
        try:
            st = dict(self._daemon("status") or {})  # type: ignore[call-overload]
        except Exception:  # noqa: BLE001
            return False
        return bool(dict(st.get("auth") or {}).get("totp_confirmed"))

    async def alias_test(self, alias: str) -> bool:
        """Probe `true` on the alias through the executor. Turns the executor ON temporarily and ALWAYS restores its previous state."""
        try:
            was_on = (await self._ex.status()).on
        except CsbError:
            return False
        try:
            if not was_on:
                await self._ex.set_on(True, reason="setup alias test")
            return (await self._ssh.probe(alias)).exit_status == 0
        except CsbError:
            return False
        finally:
            if not was_on:
                await self._ex.set_on(False, reason="setup alias test done")

    async def executor_on(self) -> bool:
        try:
            return (await self._ex.status()).on
        except CsbError:
            return False

    async def set_bridge(self, on: bool) -> None:
        """Wizard extension (not in the frozen port): executor + daemon (tunnel) ON/OFF together while the connector is added."""
        await self._ex.set_on(on, reason="setup connector")
        await self._dc.op("on" if on else "off")

    async def has_grants(self) -> bool:
        try:
            st = dict(await self._dc.op("status") or {})
        except Exception:  # noqa: BLE001
            return False
        return int(dict(st.get("sessions") or {}).get("count", 0)) > 0

    async def doctor_failures(self) -> Sequence[str]:
        rc, out, _e = await asyncio.to_thread(self._cli, "doctor", timeout_s=120)
        try:
            d = dict(json.loads(out.strip().splitlines()[-1]).get("data") or {})
        except (ValueError, IndexError, AttributeError):
            return [] if rc == 0 else ["doctor did not run"]
        return [f'{c["name"]}: {c.get("detail", "")}' for c in d.get("checks", []) if c.get("status") == "FAIL"]

    # ---- legacy
    def legacy_found(self) -> LegacyInventory:
        return scan_legacy(self._cfgp, pointer=self._ptr, service_home=self._home(self._user_for_scan()))

    def _user_for_scan(self) -> str:
        """The service user of the (possibly old) config; falls back to the default name."""
        old = find_old_config(self._cfgp, pointer=self._ptr, service_home=None)
        src = old.raw if old else self._cfg_dict()
        return str(dict(src.get("server") or {}).get("service_user", "csb"))  # type: ignore[call-overload]
