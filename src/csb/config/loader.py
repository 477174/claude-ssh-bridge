"""Config loading, semantic validation, permission checks. Pure stdlib + schema."""
from __future__ import annotations

import hashlib
import json
import os
import pwd
import re
import stat
import tomllib
from collections.abc import Mapping
from pathlib import Path

from pydantic import ValidationError

from csb.config.schema import SYSTEM_CONFIG_POINTER, Config
from csb.errors import ConfigError, InsecurePermissionsError

SYSTEM_INSTALL_META = "/etc/csb/install.json"  # written by `csb service install` (root:root 0644): {"exe": service-user-runnable csb}
ALIAS_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}\Z")
_BAD_VALUE_RE = re.compile(r"[\s\"'\\\x00-\x1f]")


def expand(p: str) -> Path:
    return Path(os.path.expanduser(p))


def config_hash(cfg: Config) -> str:
    """sha256 of canonical JSON of the validated config (comments/formatting do not matter)."""
    blob = json.dumps(cfg.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(blob.encode()).hexdigest()


def safe_token(value: str, what: str) -> str:
    """Reject whitespace/quotes/control chars in values rendered into ssh/systemd text."""
    if not value or _BAD_VALUE_RE.search(value) or value.startswith("-"):
        raise ConfigError(f"unsafe value for {what}", field=what)
    return value


def state_path(raw: str, state_dir: Path) -> Path:
    """Secret/state paths: `~` expands, absolute stays, relative is under the SERVICE USER's state dir (never the root-owned config dir)."""
    p = expand(raw)
    return p if p.is_absolute() else state_dir / p


def validate_semantics(cfg: Config) -> None:
    for name in cfg.aliases:
        if not ALIAS_RE.match(name):
            raise ConfigError(f"invalid alias name {name!r}", alias=name)


def _mode(path: Path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


def root_unmapped() -> bool:
    """True inside a user namespace that does not map uid 0 (hardened user-unit sandbox): root-owned files then show the overflow uid."""
    try:
        for ln in Path("/proc/self/uid_map").read_text().splitlines():
            inside, _o, count = (int(x) for x in ln.split()[:3])
            if inside <= 0 < inside + count:
                return False
    except (OSError, ValueError):
        return False
    return True


def overflow_uid() -> int:
    try:
        return int(Path("/proc/sys/kernel/overflowuid").read_text())
    except (OSError, ValueError):
        return 65534


def check_config_perms(path: Path, service_uid: int | None = None, *, owner_uid: int | None = 0) -> None:
    """Refuse world-accessible, group-writable, non-root-owned (`owner_uid`; None = skip) or service-user-owned config (S16, Amendment 13:
    the executor allowlist lives here, so only root may write it)."""
    st = os.stat(path)
    if not stat.S_ISREG(st.st_mode):
        raise InsecurePermissionsError(f"{path} is not a regular file", path=str(path))
    if owner_uid == 0 and st.st_uid == overflow_uid() and root_unmapped():
        pass  # root-owned, seen through the unit sandbox's user namespace
    elif owner_uid is not None and st.st_uid != owner_uid:
        raise InsecurePermissionsError(f"{path} must be owned by uid {owner_uid} (root-owned config)", path=str(path))
    if st.st_mode & 0o027:
        raise InsecurePermissionsError(
            f"{path} mode {oct(stat.S_IMODE(st.st_mode))} too open (max 0640)", path=str(path))
    if service_uid is not None and st.st_uid == service_uid:
        raise InsecurePermissionsError(f"{path} is owned by the service user", path=str(path))


def _secret_paths(cfg: Config) -> list[str]:
    """Absolute/`~` secret paths only; state-relative ones are checked where the state dir is known (doctor)."""
    return [c for c in (cfg.tunnel.api_token_file, cfg.tunnel.credentials_file) if c and (c.startswith(("~", "/")))]


def check_secret_perms(cfg: Config) -> None:
    for s in _secret_paths(cfg):
        p = expand(s)
        if p.exists() and _mode(p) & 0o077:
            raise InsecurePermissionsError(f"secret file {p} too open (need 0600)", path=str(p))


def _service_uid(name: str | None) -> int | None:
    if not name:
        return None
    try:
        return pwd.getpwnam(name).pw_uid
    except KeyError:
        return None


V1_HINT = "config schema v1 (gate/vault model) is no longer supported: run: sudo csb migrate"


def parse_config(text: str) -> Config:
    try:
        raw = tomllib.loads(text)
        if raw.get("schema_version") == 1 or "vault" in raw or "ticket" in raw:
            raise ConfigError(V1_HINT, fix_hint="sudo csb migrate")
        cfg = Config.model_validate(raw)
    except (tomllib.TOMLDecodeError, ValidationError) as e:
        raise ConfigError(f"invalid config: {e}") from e
    validate_semantics(cfg)
    return cfg


def load_config(path: Path, *, check_perms: bool = True, service_uid: int | None = None, owner_uid: int | None = 0) -> Config:
    if not path.is_file():
        raise ConfigError(f"config not found: {path}", path=str(path))
    if check_perms:
        check_config_perms(path, service_uid, owner_uid=owner_uid)
    cfg = parse_config(path.read_text(encoding="utf-8"))
    if check_perms:
        check_secret_perms(cfg)
        if service_uid is None and os.geteuid() != 0:
            sid = _service_uid(cfg.server.service_user)
            if sid is not None:
                check_config_perms(path, sid, owner_uid=owner_uid)
    return cfg


def read_config_pointer(pointer: Path = Path(SYSTEM_CONFIG_POINTER), *, owner_uid: int = 0) -> Path | None:
    """Validated system pointer (H11): regular non-symlink file owned by `owner_uid`, not group/world-writable, one absolute
    line naming a regular, non-symlink file. Absent pointer => None; present-but-invalid => InsecurePermissionsError/ConfigError."""
    try:
        st = os.lstat(pointer)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(st.st_mode):
        raise InsecurePermissionsError(f"{pointer} is not a regular file", path=str(pointer))
    if st.st_uid != owner_uid or st.st_mode & 0o022:
        raise InsecurePermissionsError(f"{pointer} must be root-owned and not group/world-writable", path=str(pointer))
    lines = [ln for ln in pointer.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if len(lines) != 1 or not lines[0].startswith("/") or _BAD_VALUE_RE.search(lines[0].strip()):
        raise ConfigError(f"{pointer} must hold exactly one absolute path", path=str(pointer))
    target = Path(lines[0].strip())
    if target.is_symlink() or not target.is_file():
        raise ConfigError(f"{pointer} points to a missing/non-regular/symlink file: {target}", path=str(pointer))
    return target


def read_install_exe(meta: Path = Path(SYSTEM_INSTALL_META), *, owner_uid: int = 0) -> str | None:
    """Validated install metadata (D1): regular non-symlink file owned by `owner_uid`, not group/world-writable, JSON
    {"exe": absolute path}. Absent => None. The exe is what root re-execs as the service user (never root's own interpreter):
    it must be absolute, a regular executable, and itself not group/world-writable (root-controlled code runs as csb)."""
    try:
        st = os.lstat(meta)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(st.st_mode) or st.st_uid != owner_uid or st.st_mode & 0o022:
        raise InsecurePermissionsError(f"{meta} must be a regular root-owned file, not group/world-writable", path=str(meta))
    try:
        exe = json.loads(meta.read_text(encoding="utf-8"))["exe"]
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise ConfigError(f"{meta} is not valid install metadata", path=str(meta)) from e
    if not isinstance(exe, str) or not exe.startswith("/") or _BAD_VALUE_RE.search(exe):
        raise ConfigError(f"{meta}: exe must be an absolute path", path=str(meta))
    p = Path(exe)
    if not p.is_file() or not os.access(p, os.X_OK) or os.stat(p).st_mode & 0o022:
        raise ConfigError(f"{meta}: {exe} is missing, not executable or group/world-writable; re-run `csb service install`", path=str(meta))
    return exe


def config_candidates(explicit: Path | None, env: Mapping[str, str], home: Path | None = None) -> list[Path]:
    """Ordered candidates: --config > $CSB_CONFIG > ~/.config/csb/config.toml (the pointer comes last, see discover)."""
    out: list[Path] = []
    if explicit is not None:
        out.append(explicit)
    if env.get("CSB_CONFIG"):
        out.append(expand(env["CSB_CONFIG"]))
    base = Path(env["XDG_CONFIG_HOME"]) if env.get("XDG_CONFIG_HOME") else (home or Path.home()) / ".config"
    out.append(base / "csb" / "config.toml")
    return out


def discover_config_path(explicit: Path | None = None, env: Mapping[str, str] | None = None, *, home: Path | None = None,
                         pointer: Path = Path(SYSTEM_CONFIG_POINTER), pointer_owner_uid: int = 0,
                         require: bool = False) -> Path:
    """--config > $CSB_CONFIG > user config (if it exists) > validated system pointer. Explicit/env paths win even if absent.
    Nothing found: the user default path (`require=False`) or ConfigError listing every path tried."""
    env = os.environ if env is None else env
    cands = config_candidates(explicit, env, home)
    for c in cands[:-1]:
        return c  # explicit or env: honoured as given (load reports "not found")
    user = cands[-1]
    if user.is_file():
        return user
    ptr = read_config_pointer(pointer, owner_uid=pointer_owner_uid)
    if ptr is not None:
        return ptr
    if require:
        raise ConfigError("no config found; tried: " + ", ".join(str(p) for p in [user, pointer]))
    return user
