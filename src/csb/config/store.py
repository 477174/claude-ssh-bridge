"""ConfigStore implementation: TOML SSOT + state.json, atomic writes."""
from __future__ import annotations

import json
import os
import pwd
import stat
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import tomli_w

from csb.config.loader import load_config, validate_semantics
from csb.config.schema import Config
from csb.errors import ConfigError

STATE_FILE = "state.json"
DEFAULT_STATE: dict[str, Any] = {"enabled": False, "panic_locked": False}


def atomic_write(path: Path, data: str, mode: int, *, preserve: bool = False) -> None:
    """`preserve`: when replacing an existing file keep its mode and (as root) owner/group, e.g. a root:csb 0640 config."""
    path.parent.mkdir(parents=True, exist_ok=True)
    old = os.stat(path) if preserve and path.exists() else None
    if old is not None:
        mode = stat.S_IMODE(old.st_mode)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            os.fchmod(f.fileno(), mode)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
            if old is not None and os.geteuid() == 0:
                os.fchown(f.fileno(), old.st_uid, old.st_gid)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


def forbid_root_state(state_dir: Path, service_user: str) -> None:
    """D3: root must never create csb state under root's home when a (non-root) service user is configured; the CLI delegates
    to the service user instead. Resolved paths, so `/root/x/../y` and symlinks cannot slip through."""
    if os.geteuid() != 0 or service_user == "root":
        return
    home = Path(pwd.getpwuid(0).pw_dir).resolve()
    if state_dir.resolve().is_relative_to(home):
        raise ConfigError(f"refusing to create csb state under {home} as root ({state_dir}): run as the service user "
                          f"{service_user!r} (`csb` delegates automatically; `csb service install` sets this up)")


class TomlConfigStore:
    def __init__(self, path: Path, state_dir: Path | None = None, *,
                 file_mode: int = 0o600, check_perms: bool = True, owner_uid: int | None = 0) -> None:
        self._path = path
        self._state_dir = state_dir
        self._mode = file_mode
        self._check = check_perms
        self._owner_uid = owner_uid

    def path(self) -> Path:
        return self._path

    def state_dir(self) -> Path:
        """Explicit > the SERVICE USER's state dir (<home>/.local/state/csb; secrets live there, never under the root-owned config dir)
        when that account exists and is not the current user > $XDG_STATE_HOME/csb > ~/.local/state/csb."""
        if self._state_dir is not None:
            return self._state_dir
        try:
            user = self.load().server.service_user
            pw = pwd.getpwnam(user)
            if pw.pw_uid != os.geteuid():
                return Path(pw.pw_dir) / ".local" / "state" / "csb"
        except (ConfigError, OSError, KeyError):
            pass
        return Path(os.environ.get("XDG_STATE_HOME") or "~/.local/state").expanduser() / "csb"

    def load(self) -> Config:
        return load_config(self._path, check_perms=self._check, owner_uid=self._owner_uid)

    def save(self, cfg: Config) -> None:
        validate_semantics(cfg)
        data = tomli_w.dumps(cfg.model_dump(mode="json", exclude_none=True))
        atomic_write(self._path, data, self._mode, preserve=True)

    def read_state(self) -> Mapping[str, Any]:
        p = self.state_dir() / STATE_FILE
        try:
            raw = json.loads(p.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                raise TypeError("state not an object")
        except FileNotFoundError:
            return dict(DEFAULT_STATE)
        except (OSError, ValueError, TypeError):  # unreadable => disabled + locked-down (S17)
            return {**DEFAULT_STATE, "unreadable": True}
        return {**DEFAULT_STATE, **raw}

    def write_state(self, state: Mapping[str, Any]) -> None:
        try:
            data = json.dumps(dict(state), sort_keys=True, indent=2)
        except TypeError as e:
            raise ConfigError(f"state not serialisable: {e}") from e
        sd = self.state_dir()
        try:
            user = self.load().server.service_user
        except (ConfigError, OSError):
            user = ""  # no loadable config: the state path alone decides
        forbid_root_state(sd, user)
        atomic_write(sd / STATE_FILE, data, 0o600)
