"""`HostProvisioner` adapter: privileged, idempotent host mutations for `csb setup`. Runs as root; argv only (never a shell).

Rules enforced here (regression-tested): nothing is created under root's HOME; config is root:<user's primary gid> 0640 in a ROOT-owned dir (the executor allowlist); pointers
root 0644; tunnel credentials <user>:<gid> 0600 in the service user's state dir; the source credentials are never modified
(except staging files made by create_tunnel, which are shredded once copied). Global WSL changes only with allow_wsl_automount.
"""
from __future__ import annotations

import json
import os
import pwd
import re
import shutil
import tempfile
import time
import tomllib
from collections.abc import Sequence
from pathlib import Path

from csb.adapters import root_checks as rc_mod
from csb.adapters.cloudflared import shred
from csb.adapters.daemon_control import run_sync
from csb.adapters.process_supervisor import Runner, run_argv
from csb.adapters.service_user import create_argv
from csb.config.generators import executor as exec_gen
from csb.config.loader import (
    SYSTEM_INSTALL_META,
    config_hash,
    parse_config,
    read_config_pointer,
    read_install_exe,
)
from csb.config.schema import SYSTEM_CONFIG_POINTER, Config
from csb.errors import ConfigError, SetupBlockedError

STAGING_PREFIX = "csb-cred-"
_HOST_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}$")
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_SCRIPT = "update-cloudflared.sh"
_VER = re.compile(r"(\d{4}\.\d+\.\d+)")


def _blocked(step: str, msg: str, hint: str) -> SetupBlockedError:
    return SetupBlockedError(msg, step=step, fix_hint=hint)


class SystemHostProvisioner:
    def __init__(self, *, run: Runner = run_argv, opt: Path = rc_mod.OPT_DIR, meta: Path = Path(SYSTEM_INSTALL_META),
                 pointer: Path = Path(SYSTEM_CONFIG_POINTER), root_home: Path | None = None, script: Path | None = None,
                 require_root: bool = True, staging_dir: Path | None = None, systemd_dir: Path = Path("/etc/systemd/system")) -> None:
        self._run, self._opt, self._meta, self._ptr = run, opt, meta, pointer
        self._sysd = systemd_dir
        self._root_home = root_home or Path(pwd.getpwuid(0).pw_dir)
        self._script, self._require_root = script, require_root
        self._staging = staging_dir if staging_dir is not None else (Path("/run") if Path("/run").is_dir() else None)

    # ---- helpers
    def _root(self, step: str) -> None:
        if self._require_root and os.geteuid() != 0:
            raise _blocked(step, "root privileges required", "run `sudo csb setup`")

    def _pw(self, user: str, step: str) -> pwd.struct_passwd:
        try:
            pw = pwd.getpwnam(user)
        except KeyError:
            raise _blocked(step, f"service user {user!r} does not exist", "run the service_user step first") from None
        if pw.pw_uid == 0:
            raise _blocked(step, "the service user must not be root", "use --service-user csb")
        return pw

    def _not_root_home(self, p: Path, step: str) -> None:
        r = os.path.realpath(p)
        h = os.path.realpath(self._root_home)
        if r == h or r.startswith(h + os.sep):
            raise _blocked(step, f"refusing to create files under {h}", "use the service user's directories")

    def _mkdirs(self, d: Path, pw: pwd.struct_passwd) -> None:
        """mkdir -p; newly created dirs become <user>:<primary gid> 0700 (existing ones are left alone)."""
        missing = []
        p = d
        while not p.exists():
            missing.append(p)
            p = p.parent
        for m in reversed(missing):
            m.mkdir(mode=0o700)
            os.chown(m, pw.pw_uid, pw.pw_gid)
            os.chmod(m, 0o700)

    def _mkdirs_root(self, d: Path) -> None:
        missing = []
        p = d
        while not p.exists():
            missing.append(p)
            p = p.parent
        for m in reversed(missing):
            m.mkdir(mode=0o755)
            os.chown(m, 0, 0)
            os.chmod(m, 0o755)

    def _sync(self, argv: list[str], timeout_s: float = 60.0, env: dict[str, str] | None = None) -> tuple[int, str, str]:
        if env is not None:
            return run_sync(run_argv(argv, timeout_s, env))
        return run_sync(self._run(argv))

    def _as_user(self, pw: pwd.struct_passwd, argv: list[str]) -> tuple[int, str, str]:
        env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": pw.pw_dir, "USER": pw.pw_name, "LOGNAME": pw.pw_name,
               "CSB_DELEGATED": "1"}
        if Path(f"/run/user/{pw.pw_uid}").is_dir():
            env["XDG_RUNTIME_DIR"] = f"/run/user/{pw.pw_uid}"
        cmd = ["setpriv", f"--reuid={pw.pw_uid}", f"--regid={pw.pw_gid}", "--init-groups", "--inh-caps=-all",
               "--bounding-set=-all", "--no-new-privs", *argv]
        return self._sync(cmd, 120.0, env)

    # ---- port
    def ensure_service_user(self, name: str) -> None:
        try:
            pwd.getpwnam(name)
            return
        except KeyError:
            pass
        self._root("service_user")
        argv = create_argv(name, uid=0)  # validates the name; plain useradd (no sudo chicken-and-egg)
        rc, _o, err = self._sync(argv)
        if rc != 0:
            raise _blocked("service_user", f"useradd failed (rc={rc}): {err.strip()[:200]}", f"run manually: {' '.join(argv)}")

    def install_tree(self, user: str) -> Path:
        self._root("install")
        pw = self._pw(user, "install")
        try:
            exe = Path(run_sync(rc_mod.install_tool(self._run, rc_mod.tool_spec(), self._opt)))
        except ConfigError as e:
            raise _blocked("install", str(e), "install csb under /opt/csb manually (see message)") from e
        rc, _o, err = self._as_user(pw, [str(exe), "--version"])
        if rc != 0:
            raise _blocked("install", f"{user} cannot run {exe}: {err.strip()[:200]}",
                           f"chmod -R a+rX {self._opt}; python must live under {self._opt}/python (root's HOME is 0700)")
        return self._opt

    def write_pointers(self, config_path: Path, install_root: Path) -> None:
        self._root("install")
        rc_mod.write_install_meta(str(install_root / "bin" / "csb"), self._meta)
        rc_mod.write_pointer(config_path, self._ptr)

    def write_config(self, user: str, config_path: Path, text: str) -> None:
        self._root("config")
        pw = self._pw(user, "config")
        if not config_path.is_absolute():
            raise ConfigError("config path must be absolute", path=str(config_path))
        self._not_root_home(config_path, "config")
        try:
            tomllib.loads(text)
        except ValueError as e:
            raise ConfigError(f"generated config is not valid TOML: {e}") from None
        self._mkdirs_root(config_path.parent)  # root:root 0755: the executor refuses a config whose dir the service user could write
        fd, tmp = tempfile.mkstemp(dir=config_path.parent, prefix=".config-")
        try:
            with os.fdopen(fd, "w") as f:
                f.write(text)
            os.chown(tmp, 0, pw.pw_gid)  # root:<primary gid> (loader refuses a service-user-owned config)
            os.chmod(tmp, 0o640)
            os.replace(tmp, config_path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise
        self._apply_artefacts(pw, config_path)

    def _apply_artefacts(self, pw: pwd.struct_passwd, config_path: Path) -> None:
        """`csb config apply` AS the service user: generated ssh config / known_hosts / tunnel yml. `serve` refuses to start on config_drift without it."""
        exe = read_install_exe(self._meta)
        if exe is None:  # no install tree yet (unit tests / partial host): nothing can run
            return
        rc, _o, err = self._as_user(pw, [exe, "--config", str(config_path), "config", "apply"])
        if rc != 0:
            raise _blocked("config", f"config apply failed: {err.strip()[-300:]}", f"as {pw.pw_name}: csb --config {config_path} config apply")

    def install_unit(self, user: str) -> None:
        self._root("unit")
        pw = self._pw(user, "unit")
        exe = read_install_exe(self._meta)
        if exe is None:
            raise _blocked("unit", f"no install metadata ({self._meta})", "run the install step first")
        rc, _o, err = self._sync(["loginctl", "enable-linger", user])
        if rc != 0:
            raise _blocked("unit", f"enable-linger failed: {err.strip()[:200]}", f"loginctl enable-linger {user}")
        rt = Path(f"/run/user/{pw.pw_uid}")
        for _ in range(50):  # systemd starts user@UID asynchronously after linger
            if rt.is_dir():
                break
            time.sleep(0.2)
        else:
            raise _blocked("unit", f"{rt} did not appear (user manager not running)", f"systemctl start user@{pw.pw_uid}")
        rc, _o, err = self._as_user(pw, [exe, "service", "install", "--no-start"])  # config found via the pointer
        if rc != 0:
            raise _blocked("unit", f"service install failed: {err.strip()[-300:]}", f"as {user}: csb service install --no-start")
        rc, _o, err = self._as_user(pw, ["systemctl", "--user", "enable", "csb.service"])
        if rc != 0:
            raise _blocked("unit", f"systemctl enable failed: {err.strip()[:200]}", f"as {user}: systemctl --user enable csb.service")

    def install_executor_units(self, owner: str, user: str) -> None:
        """csb-executor.socket + csb-executor.service (Amendment 13 §3.8) into the system unit dir, enabled; the socket is started
        (socket activation: the service itself starts on the first connection and exits when idle)."""
        self._root("units")
        self._pw(user, "units")
        try:
            pwd.getpwnam(owner)
        except KeyError:
            raise _blocked("units", f"owner account {owner!r} does not exist", "pass --owner <account whose ~/.ssh holds the keys>") from None
        cfgp, exe = read_config_pointer(self._ptr), read_install_exe(self._meta)
        if cfgp is None or exe is None:
            raise _blocked("units", "config pointer / install metadata missing", "run the install and config steps first")
        cfg = parse_config(cfgp.read_text())
        h = config_hash(cfg)
        py = Path(exe).resolve().parent / "python"
        if not py.exists():
            raise _blocked("units", f"no python next to {exe}", "re-run the install step")
        texts = {exec_gen.SOCKET_UNIT: exec_gen.socket_unit(cfg, h, owner=owner, service_user=user),
                 exec_gen.SERVICE_UNIT: exec_gen.service_unit(cfg, h, owner=owner, python_path=str(py))}
        changed = False
        for name, text in texts.items():
            dest = self._sysd / name
            if dest.is_file() and dest.read_text() == text:
                continue
            fd, tmp = tempfile.mkstemp(dir=self._sysd, prefix=".csb-unit-")
            try:
                with os.fdopen(fd, "w") as f:
                    f.write(text)
                os.chmod(tmp, 0o644)
                os.replace(tmp, dest)
            except BaseException:
                Path(tmp).unlink(missing_ok=True)
                raise
            changed = True
        for argv in (["systemctl", "daemon-reload"], ["systemctl", "enable", "--now", exec_gen.SOCKET_UNIT],
                     *([["systemctl", "restart", exec_gen.SOCKET_UNIT]] if changed else [])):
            rc, _o, err = self._sync(argv)
            if rc != 0:
                raise _blocked("units", f"{' '.join(argv)} failed: {err.strip()[:200]}", f"run manually: {' '.join(argv)}")

    def _audit_path(self, pw_home: str, config: Path) -> Path:
        try:
            raw = tomllib.loads(config.read_text()).get("audit", {}).get("path")
        except (OSError, ValueError):
            raw = None
        raw = str(raw or Config.model_fields["audit"].default.path)
        if raw.startswith("~/"):
            return Path(pw_home) / raw[2:]
        return Path(raw) if raw.startswith("/") else Path(pw_home) / ".local" / "state" / "csb" / raw

    def harden(self, *, allow_wsl_automount: bool) -> Sequence[str]:
        self._root("harden")
        cfg = read_config_pointer(self._ptr)
        exe = read_install_exe(self._meta)
        if cfg is None or exe is None:
            raise _blocked("harden", "config pointer / install metadata missing", "run the install and config steps first")
        user = str(tomllib.loads(cfg.read_text()).get("server", {}).get("service_user", "csb"))
        pw = self._pw(user, "harden")
        try:
            rep = run_sync(rc_mod.harden(self._audit_path(pw.pw_dir, cfg), cfg, exe, run=self._run, confirm=lambda _p: True,
                                         wsl=None if allow_wsl_automount else False))  # False: never touch /etc/wsl.conf
        except PermissionError as e:  # chattr +a without CAP_LINUX_IMMUTABLE (e.g. a container)
            raise _blocked("harden", f"cannot seal the audit log: {e.strerror}", "needs root with CAP_LINUX_IMMUTABLE (not in a restricted container)") from e
        actions = [f"audit {n}: {s}" for n, s in dict(rep.get("segments") or {}).items()]  # type: ignore[call-overload]
        actions += [f"seal units: {'ok' if rep.get('seal_units') else 'installed'}", f"config pointer: {'ok' if rep.get('pointer') else 'written'}"]
        from csb.adapters import wsl
        if wsl.is_wsl():
            actions.append("wsl.conf: applied (needs `wsl --shutdown`)" if allow_wsl_automount else "wsl.conf: SKIPPED (global; pass --allow-wsl-automount)")
        return actions

    def _script_path(self) -> Path:
        cands = [self._script] if self._script else [Path(__file__).resolve().parents[3] / "scripts" / _SCRIPT,
                                                     Path(__file__).resolve().parent.parent / "scripts" / _SCRIPT,
                                                     Path("/opt/csb/scripts") / _SCRIPT]
        for c in cands:
            if c and c.is_file():
                return c
        raise _blocked("cloudflared", f"{_SCRIPT} not found", "update cloudflared manually from the official GitHub release (verify sha256)")

    def update_cloudflared(self) -> str:
        self._root("cloudflared")
        rc, out, err = self._sync(["sh", str(self._script_path())], 300.0, dict(os.environ))
        if rc != 0:
            raise _blocked("cloudflared", f"cloudflared update failed: {(err or out).strip()[-300:]}", f"run `sudo sh {self._script_path()}`")
        m = _VER.search(out)
        if not m:
            raise _blocked("cloudflared", "updated but version unreadable", "cloudflared --version")
        return m.group(1)

    def _cf(self, step: str) -> tuple[str, Path]:
        binary = shutil.which("cloudflared")
        cert = self._root_home / ".cloudflared" / "cert.pem"
        if not binary:
            raise _blocked(step, "cloudflared not installed", "run the cloudflared step")
        if not cert.is_file():
            raise _blocked(step, "no cloudflared login (cert.pem)", "run `cloudflared tunnel login` as root (browser), then re-run")
        return binary, cert

    def copy_tunnel_credentials(self, src: Path, user: str) -> Path:
        self._root("creds")
        pw = self._pw(user, "creds")
        try:
            data = src.read_bytes()
            tid = str(json.loads(data)["TunnelID"])
        except (OSError, ValueError, KeyError, TypeError) as e:
            raise _blocked("creds", f"unreadable tunnel credentials {src}", "re-create the tunnel or pick the right credentials file") from e
        state = Path(pw.pw_dir) / ".local" / "state" / "csb"
        dest = state / "tunnel-credentials.json"
        self._not_root_home(dest, "creds")
        self._mkdirs(state, pw)
        if dest.is_file() and dest.read_bytes() == data:
            os.chown(dest, pw.pw_uid, pw.pw_gid)
            os.chmod(dest, 0o600)
        else:
            fd, tmp = tempfile.mkstemp(dir=state, prefix=".cred-")
            try:
                with os.fdopen(fd, "wb") as f:
                    f.write(data)
                os.chown(tmp, pw.pw_uid, pw.pw_gid)
                os.chmod(tmp, 0o600)
                os.replace(tmp, dest)
            except BaseException:
                Path(tmp).unlink(missing_ok=True)
                raise
        if src.parent.name.startswith(STAGING_PREFIX) and tid:
            shred(src)  # create_tunnel staging copy, consumed
            shutil.rmtree(src.parent, ignore_errors=True)
        return dest

    def create_tunnel(self, name: str) -> tuple[str, Path]:
        self._root("tunnel")
        if not _NAME_RE.fullmatch(name):
            raise ConfigError(f"invalid tunnel name {name!r}")
        binary, cert = self._cf("tunnel")
        stage = Path(tempfile.mkdtemp(prefix=STAGING_PREFIX, dir=self._staging))  # tmpfs 0700 root; never under /root
        out = stage / "cred.json"
        rc, _o, err = self._sync([binary, "--origincert", str(cert), "tunnel", "create", "--cred-file", str(out), name])
        try:
            if rc != 0 or not out.is_file():
                hint = "pick another --tunnel-name or reuse the existing tunnel" if "already exists" in err.lower() else "cloudflared tunnel list"
                raise _blocked("tunnel", f"tunnel create failed: {err.strip()[:200]}", hint)
            tid = str(json.loads(out.read_text())["TunnelID"])
        except (ValueError, KeyError, SetupBlockedError) as e:
            shutil.rmtree(stage, ignore_errors=True)
            if isinstance(e, SetupBlockedError):
                raise
            raise _blocked("tunnel", "cloudflared wrote unreadable credentials", "cloudflared tunnel list") from e
        os.chmod(out, 0o600)
        return tid, out

    def route_dns(self, tunnel: str, hostname: str) -> None:
        self._root("dns")
        if not _HOST_RE.fullmatch(hostname) or not _NAME_RE.fullmatch(tunnel) and not re.fullmatch(r"[0-9a-f-]{36}", tunnel):
            raise ConfigError("invalid tunnel or hostname")
        binary, cert = self._cf("dns")
        rc, _o, err = self._sync([binary, "--origincert", str(cert), "tunnel", "route", "dns", tunnel, hostname])
        if rc != 0 and "already exists" not in err.lower():
            raise _blocked("dns", f"route dns failed: {err.strip()[:200]}", f"cloudflared tunnel route dns {tunnel} {hostname} (check the zone)")
