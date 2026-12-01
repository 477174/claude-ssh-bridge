"""Legacy (v1 gate/vault model) detection + cleanup, Amendment 13 §8. Idempotent; never raises for a single bad target.

Targets are cleaned over the OWNER's ssh (`ssh <alias>` exactly as the owner would type it): back up authorized_keys, drop ONLY the csb-marked
blocks, remove csb-gate + /etc/csb gate files, then verify every non-csb line is byte-identical (else restore the backup and report skipped).
Local artefacts (vault, plaintext bridge key, ticket keys, agent sockets, old TOTP seed/PNG, old tunnel credential) are wiped last.
Nothing here ever logs file contents."""
from __future__ import annotations

import asyncio
import base64
import contextlib
import os
import pwd
import re
import shlex
import stat
import tomllib
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from csb.errors import MigrationError
from csb.ports import Clock, LegacyInventory, LegacyReport

BEGIN_RE = re.compile(rb"^# BEGIN csb-bridge( |$)")
END_RE = re.compile(rb"^# END csb-bridge( |$)")
AK = '"$HOME/.ssh/authorized_keys"'
GATE_FILES = ("/usr/local/sbin/csb-gate", "/etc/csb/gate.conf", "/etc/csb/ticket.key")
NONCES = "/var/lib/csb/nonces"
MANUAL = ("manual cleanup on the target: remove the lines between '# BEGIN csb-bridge <alias>' and '# END csb-bridge <alias>' from "
          "~/.ssh/authorized_keys; as root: rm -f " + " ".join(GATE_FILES) + f"; rm -rf {NONCES}; rmdir /etc/csb /var/lib/csb")
STATE_REL = Path(".local/state/csb")
CONF_REL = Path(".config/csb")

# (alias, remote command string) -> (rc, stdout bytes, stderr text)
SshRun = Callable[[str, str], Awaitable[tuple[int, bytes, str]]]


# ------------------------------------------------------------------ pure helpers
def strip_csb_blocks(data: bytes) -> tuple[bytes, int]:
    """authorized_keys bytes -> (bytes without csb-marked blocks, #blocks). Unterminated BEGIN => ValueError (never eat the rest of the file)."""
    out: list[bytes] = []
    n, inside = 0, False
    for ln in data.splitlines(keepends=True):
        if not inside and BEGIN_RE.match(ln):
            inside, n = True, n + 1
        elif inside:
            if END_RE.match(ln):
                inside = False
        else:
            out.append(ln)
    if inside:
        raise ValueError("unterminated csb block")
    return b"".join(out), n


def owner_ssh_run(owner: str, *, ssh_bin: str = "ssh", timeout_s: float = 60.0) -> SshRun:
    """Real runner (host-key policy = the owner's own ssh config; BatchMode never prompts): `ssh <opts> -- <alias> <remote>` as the owner (privileges dropped with setpriv when root and owner != root)."""
    pw = pwd.getpwnam(owner)

    async def run(alias: str, remote: str) -> tuple[int, bytes, str]:
        argv = [ssh_bin, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ClearAllForwardings=yes",
                "-o", "ForwardAgent=no", "-o", "ForwardX11=no", "-T", "--", alias, remote]
        if os.geteuid() == 0 and pw.pw_uid != 0:
            argv = ["setpriv", f"--reuid={pw.pw_uid}", f"--regid={pw.pw_gid}", "--init-groups", "--inh-caps=-all", "--bounding-set=-all",
                    "--no-new-privs", *argv]
        env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": pw.pw_dir, "USER": pw.pw_name, "LOGNAME": pw.pw_name, "LANG": "C.UTF-8"}
        if os.environ.get("SSH_AUTH_SOCK"):
            env["SSH_AUTH_SOCK"] = os.environ["SSH_AUTH_SOCK"]
        try:
            p = await asyncio.create_subprocess_exec(*argv, stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE,
                                                     stderr=asyncio.subprocess.PIPE, env=env, start_new_session=True)
        except FileNotFoundError:
            return 127, b"", f"{argv[0]}: not found"
        try:
            out, err = await asyncio.wait_for(p.communicate(), timeout_s)
        except TimeoutError:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(p.pid, 9)
            await p.wait()
            return 124, b"", "timeout"
        return p.returncode or 0, out, err.decode(errors="replace")[:300]

    return run


# ------------------------------------------------------------------ scan (read-only)
def _v1(path: Path) -> dict[str, object] | None:
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return raw if raw.get("schema_version") == 1 or "vault" in raw or "ticket" in raw else None


def _exp(raw: str, home: Path) -> Path:
    return home / raw[2:] if raw.startswith("~/") else Path(raw)


@dataclass(frozen=True, slots=True)
class OldConfig:
    path: Path
    raw: dict[str, object]


def find_old_config(config_path: Path, *, pointer: Path | None, service_home: Path | None) -> OldConfig | None:
    cands = [config_path]
    if pointer is not None:
        try:
            cands.append(Path(pointer.read_text().strip()))
        except OSError:
            pass
    if service_home is not None:
        cands.append(service_home / CONF_REL / "config.toml")
    for c in dict.fromkeys(cands):
        raw = _v1(c) if c.is_file() else None
        if raw is not None:
            return OldConfig(c, raw)
    return None


def scan_legacy(config_path: Path, *, pointer: Path | None = None, service_home: Path | None = None) -> LegacyInventory:
    """What the old model left behind. TOTP seed/PNG, the old tunnel credential and the old config dir only count when there is other
    evidence of the old model (the NEW model keeps `totp.secret` in the same state dir: it must never be mistaken for a legacy seed)."""
    old = find_old_config(config_path, pointer=pointer, service_home=service_home)
    state = (service_home / STATE_REL) if service_home else None
    conf_dir = (service_home / CONF_REL) if service_home else None
    cfg = old.raw if old else {}
    targets: list[str] = []
    for n, a in dict(cfg.get("aliases") or {}).items():  # type: ignore[call-overload]
        if isinstance(a, dict) and a.get("target_gate", True):
            targets.append(str(n))
    home = service_home or Path("/nonexistent")
    dirs: list[Path] = []
    if old:
        v, t, ssh = dict(cfg.get("vault") or {}), dict(cfg.get("ticket") or {}), dict(cfg.get("ssh") or {})  # type: ignore[call-overload]
        for key, base in ((v.get("dir"), "vault"), (v.get("runtime_dir"), "run"), (t.get("key_dir"), "tickets")):
            if key:
                dirs.append(_exp(str(key), home))
        if ssh.get("key_path"):
            dirs.append(_exp(str(ssh["key_path"]), home))
    secrets: list[Path] = []
    if state is not None:
        secrets += [state / "vault", state / "tickets", state / "ssh" / "id_ed25519", state / "ssh" / "id_ed25519.pub", state / "run" / "agent.sock"]
    for d in dirs:
        secrets.append(d)
        if d.name == "run":
            secrets.append(d / "agent.sock")
    for root in (state, conf_dir):
        if root is not None and root.is_dir():
            secrets += list(root.glob("vault.json")) + list(root.glob("*.enc")) + list(root.glob("*.enc.tmp*"))
    found = [p for p in dict.fromkeys(secrets) if os.path.lexists(p)]
    evidence = bool(old or found)
    extra: list[Path] = []
    if evidence:
        dest = (state / "tunnel-credentials.json") if state else None
        if state is not None:
            extra += [state / "totp.secret", *state.glob("*totp*.png"), *state.glob("*totp*.PNG")]
        if conf_dir is not None:
            extra += [conf_dir / "tunnel-credentials.json", conf_dir / "totp.secret"]
        tc = dict(cfg.get("tunnel") or {}).get("credentials_file")  # type: ignore[call-overload]
        if tc:
            extra.append(_exp(str(tc), home))
        auth_b = dict(dict(cfg.get("auth") or {}).get("builtin") or {})  # type: ignore[call-overload]
        if auth_b.get("totp_secret_file"):
            p = _exp(str(auth_b["totp_secret_file"]), home)
            extra.append(p if p.is_absolute() else (state or home) / p)
        found += [p for p in dict.fromkeys(extra) if os.path.lexists(p) and p != dest]
    return LegacyInventory(targets=tuple(targets), local_paths=tuple(dict.fromkeys(found)), old_config=old is not None)


# ------------------------------------------------------------------ cleaner
class SystemLegacyCleaner:
    def __init__(self, ssh_for: Callable[[str], SshRun], clock: Clock, *, roots: Iterable[Path] = ()) -> None:
        """`ssh_for`: owner -> runner (real adapter: owner_ssh_run). `roots`: dirs local deletions are confined to (empty = unconfined, tests)."""
        self._ssh_for, self._clock = ssh_for, clock
        self._roots = tuple(Path(r).resolve() for r in roots)

    # ---- remote
    @staticmethod
    async def _read(run: SshRun, alias: str, path_expr: str) -> bytes | None:
        rc, out, _e = await run(alias, f"base64 < {path_expr}")
        if rc != 0:
            return None
        try:
            return base64.b64decode(out)
        except ValueError:
            return None

    async def _target(self, run: SshRun, alias: str, ts: str, dry: bool) -> tuple[bool, str]:
        """-> (cleaned, reason). Never raises."""
        rc, _o, err = await run(alias, "true")
        if rc != 0:
            return False, f"unreachable ({(err or 'ssh failed').strip()[:100]}); {MANUAL}"
        orig = await self._read(run, alias, AK)
        if orig is None:
            return False, "authorized_keys unreadable on the target"
        try:
            expected, n = strip_csb_blocks(orig)
        except ValueError:
            return False, "unterminated csb block in authorized_keys (left untouched); " + MANUAL
        if dry:
            return True, f"would remove {n} csb block(s) and the gate files"
        if n:
            bak = f'"$HOME/.ssh/authorized_keys.csb-migrate-bak.{ts}"'
            rc, _o, err = await run(alias, f"cp -p {AK} {bak}")
            if rc != 0 or await self._read(run, alias, bak) != orig:
                return False, "backup failed; authorized_keys untouched"
            tmp = '"$HOME/.ssh/authorized_keys.csb-migrate-tmp"'
            b64 = shlex.quote(base64.b64encode(expected).decode())
            wr, _o, _e = await run(alias, f"printf %s {b64} | base64 -d > {tmp} && cat {tmp} > {AK}; r=$?; rm -f {tmp}; exit $r")
            after = await self._read(run, alias, AK)
            if wr != 0 or after is None or expected.splitlines(keepends=True) != after.splitlines(keepends=True):
                await run(alias, f"cat {bak} > {AK}")
                restored = await self._read(run, alias, AK) == orig
                return False, ("non-csb lines would change; backup restored" if restored
                               else f"RESTORE FAILED: backup kept in ~/.ssh/authorized_keys.csb-migrate-bak.{ts}")
        gate = ("S=; [ \"$(id -u)\" = 0 ] || S='sudo -n'; "
                f"$S rm -f {' '.join(GATE_FILES)} && $S rm -rf {NONCES}; r=$?; $S rmdir /etc/csb /var/lib/csb 2>/dev/null; exit $r")
        rc, _o, err = await run(alias, gate)
        if rc != 0:
            return False, "authorized_keys cleaned but gate files not removed; " + MANUAL
        return True, ""

    # ---- local
    def _confine(self, p: Path) -> None:
        if not p.is_absolute() or p == Path("/") or (self._roots and not any(p.parent.resolve().is_relative_to(r) or p.parent.resolve() == r for r in self._roots)):
            raise MigrationError(f"refusing to delete outside the legacy locations: {p}", path=str(p))

    @staticmethod
    def _wipe_file(p: Path) -> None:
        try:
            size = p.stat().st_size
            with open(p, "r+b", buffering=0) as f:  # best effort only (never relied on)
                f.write(b"\0" * min(size, 1 << 20))
                os.fsync(f.fileno())
        except OSError:
            pass
        p.unlink()

    def _remove(self, p: Path) -> None:
        if p.is_symlink() or p.is_file() or stat.S_ISSOCK(os.lstat(p).st_mode):
            if p.is_file() and not p.is_symlink():
                self._wipe_file(p)
            else:
                p.unlink()
        elif p.is_dir():
            for c in sorted(p.rglob("*"), key=lambda x: len(x.parts), reverse=True):
                if c.is_dir() and not c.is_symlink():
                    c.rmdir()
                elif c.is_file() and not c.is_symlink():
                    self._wipe_file(c)
                else:
                    c.unlink()
            p.rmdir()

    async def clean(self, inv: LegacyInventory, *, owner: str, dry_run: bool) -> LegacyReport:
        run = self._ssh_for(owner) if inv.targets else None
        ts = self._clock.now().strftime("%Y%m%d%H%M%S")
        cleaned: list[str] = []
        skipped: list[tuple[str, str]] = []
        for alias in inv.targets:
            assert run is not None
            ok, why = await self._target(run, alias, ts, dry_run)
            (cleaned.append(alias) if ok else skipped.append((alias, why)))
        removed: list[Path] = []
        for p in inv.local_paths:
            if not os.path.lexists(p):
                continue
            self._confine(p)
            if not dry_run:
                try:
                    self._remove(p)
                except OSError as e:
                    raise MigrationError(f"cannot remove {p}: {e.strerror}", path=str(p)) from e
            removed.append(p)
        seed = any(p.name.startswith("totp") for p in removed)
        return LegacyReport(tuple(cleaned), tuple(skipped), tuple(removed), seed)


@dataclass(frozen=True, slots=True)
class OldConfigText:
    path: Path
    text: str


class SystemLegacyFiles:
    """`application.migrate_legacy.LegacyFiles`: the filesystem side of the config conversion (root)."""

    def __init__(self, *, pointer: Path | None, service_home: Callable[[], Path | None], pointer_file: Path | None = None) -> None:
        self._ptr, self._home, self._pfile = pointer, service_home, pointer_file
        self._old: OldConfig | None = None

    def _pointer_file(self) -> Path:
        assert self._pfile is not None
        return self._pfile

    def old_config(self, ctx_config: Path) -> OldConfigText | None:
        self._old = find_old_config(ctx_config, pointer=self._ptr, service_home=self._home())
        return None if self._old is None else OldConfigText(self._old.path, self._old.path.read_text(encoding="utf-8"))

    def old_credentials(self, inv: LegacyInventory) -> Path | None:
        home = self._home()
        cands: list[Path] = []
        raw = dict(dict(self._old.raw if self._old else {}).get("tunnel") or {}).get("credentials_file")  # type: ignore[call-overload]
        if raw and home:
            p = _exp(str(raw), home)
            cands.append(p if p.is_absolute() else home / STATE_REL / p)
        cands += [p for p in inv.local_paths if p.name == "tunnel-credentials.json"]
        dest = (home / STATE_REL / "tunnel-credentials.json") if home else None
        return next((c for c in cands if c.is_file() and not c.is_symlink() and c != dest), None)

    def backup_config(self, old: Any) -> Path:
        bak: Path = old.path.with_name(old.path.name + ".v1.bak")
        if not bak.exists():
            fd = os.open(bak, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(old.text)
        return bak

    def install_config(self, path: Path, text: str, service_user: str) -> None:
        import tempfile
        gid = pwd.getpwnam(service_user).pw_gid
        if not path.parent.exists():
            path.parent.mkdir(parents=True, mode=0o755)
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".config-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(text)
            os.chown(tmp, 0, gid)
            os.chmod(tmp, 0o640)
            os.replace(tmp, path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise
        if self._pfile is not None:
            from csb.adapters import root_checks
            root_checks.write_pointer(path, self._pfile)

    def _untrusted_src(self, ctx_config: Path) -> Path | None:
        from csb.domain.exec_wire import chain_perms_ok
        if self._pfile is None:
            return None
        try:
            src = Path(self._pfile.read_text().strip())
        except OSError:
            return None
        if src == ctx_config or not src.is_absolute() or not src.is_file() or _v1(src) is not None:
            return None  # (a v1 config is converted + installed by the migration itself)
        parts = [Path("/"), *[Path("/", *src.parts[1:i + 1]) for i in range(1, len(src.parts))]]
        trusted = chain_perms_ok([(s.st_uid, s.st_mode, stat.S_ISLNK(s.st_mode)) for s in map(os.lstat, parts)]) \
            and chain_perms_ok([(s.st_uid, s.st_mode, False) for s in [os.lstat(os.path.realpath(src))]])
        return None if trusted else src

    def needs_relocation(self, ctx_config: Path) -> bool:
        return self._untrusted_src(ctx_config) is not None

    def relocate_config(self, ctx_config: Path) -> Path | None:
        """A schema-2 config the service user could replace (its file/any parent not root-owned) moves to `ctx_config`
        (root:<svc group> 0640, backup `<ctx_config>.relocated.bak` 0600); pointer rewritten; old copy removed. Returns the old path."""
        from csb.adapters import root_checks
        from csb.config.schema import Config
        src = self._untrusted_src(ctx_config)
        if src is None:
            return None
        if ctx_config.exists():  # the trusted copy wins; only repoint
            root_checks.write_pointer(ctx_config, self._pointer_file())
            return None
        text = src.read_text(encoding="utf-8")
        raw = tomllib.loads(text)
        Config.model_validate(raw)
        ctx_config.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(ctx_config.with_name(ctx_config.name + ".relocated.bak"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        self.install_config(ctx_config, text, str(dict(raw.get("server") or {}).get("service_user", "csb")))  # also rewrites the pointer
        src.unlink()
        return src

    def retire_config(self, old: Any, new_path: Path) -> None:
        if old.path != new_path:
            old.path.unlink(missing_ok=True)


__all__ = ["OldConfig", "OldConfigText", "SshRun", "SystemLegacyCleaner", "SystemLegacyFiles", "find_old_config", "owner_ssh_run", "scan_legacy",
           "strip_csb_blocks"]
