"""Config loading, semantic validation, permission checks. Pure stdlib + schema."""
from __future__ import annotations

import hashlib
import json
import os
import pwd
import re
import stat
import tomllib
from pathlib import Path

from pydantic import ValidationError

from csb.config.schema import Config
from csb.errors import ConfigError, InsecurePermissionsError

ALIAS_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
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


def validate_semantics(cfg: Config) -> None:
    for name, a in cfg.aliases.items():
        if not ALIAS_RE.match(name):
            raise ConfigError(f"invalid alias name {name!r}", alias=name)
        safe_token(a.host, f"aliases.{name}.host")
        safe_token(a.user, f"aliases.{name}.user")
        if a.proxy_jump is not None and (a.proxy_jump not in cfg.aliases or a.proxy_jump == name):
            raise ConfigError(f"proxy_jump of {name!r} must be another configured alias", alias=name)


def _mode(path: Path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


def check_config_perms(path: Path, service_uid: int | None = None) -> None:
    """Refuse world-accessible, group-writable, or service-user-owned config (S16)."""
    st = os.stat(path)
    if not stat.S_ISREG(st.st_mode):
        raise InsecurePermissionsError(f"{path} is not a regular file", path=str(path))
    if st.st_mode & 0o027:
        raise InsecurePermissionsError(
            f"{path} mode {oct(stat.S_IMODE(st.st_mode))} too open (max 0640)", path=str(path))
    if service_uid is not None and st.st_uid == service_uid:
        raise InsecurePermissionsError(f"{path} is owned by the service user", path=str(path))


def _secret_paths(cfg: Config) -> list[str]:
    ap = cfg.approval
    cand = [cfg.tunnel.api_token_file, cfg.tunnel.credentials_file,
            ap.ntfy and ap.ntfy.topic_file, ap.ntfy and ap.ntfy.token_file,
            ap.telegram and ap.telegram.bot_token_file, ap.webhook and ap.webhook.secret_file]
    return [c for c in cand if c]


def check_secret_perms(cfg: Config) -> None:
    key = expand(cfg.ssh.key_path)
    if key.exists():
        if _mode(key) & 0o177:
            raise InsecurePermissionsError(f"key {key} must be 0600/0400", path=str(key))
        ok = {os.geteuid()}
        if os.geteuid() == 0:  # root administers a service-user-owned key; ownership is enforced where it is used (ssh)
            sid = _service_uid(cfg.server.service_user)
            ok |= {sid} if sid is not None else set()
        if os.stat(key).st_uid not in ok:
            raise InsecurePermissionsError(f"key {key} not owned by current user", path=str(key))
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


def parse_config(text: str) -> Config:
    try:
        cfg = Config.model_validate(tomllib.loads(text))
    except (tomllib.TOMLDecodeError, ValidationError) as e:
        raise ConfigError(f"invalid config: {e}") from e
    validate_semantics(cfg)
    return cfg


def load_config(path: Path, *, check_perms: bool = True, service_uid: int | None = None) -> Config:
    if not path.is_file():
        raise ConfigError(f"config not found: {path}", path=str(path))
    if check_perms:
        check_config_perms(path, service_uid)
    cfg = parse_config(path.read_text(encoding="utf-8"))
    if check_perms:
        check_secret_perms(cfg)
        if service_uid is None and os.geteuid() != 0:
            sid = _service_uid(cfg.server.service_user)
            if sid is not None:
                check_config_perms(path, sid)
    return cfg
