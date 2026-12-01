"""Alias admin: the executor allowlist = `aliases` of the root-owned config. Connection details are NOT stored (the owner's ssh resolves them)."""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

from csb.config.schema import AliasCfg, Config
from csb.errors import AliasNotAllowedError, ConfigError
from csb.ports import ConfigStore, SshExecutor


class AliasAdmin:
    def __init__(self, *, store: ConfigStore, ssh: SshExecutor, validate: Callable[[Config], None]) -> None:
        self._store, self._ssh, self._validate = store, ssh, validate

    def list(self) -> list[dict[str, Any]]:
        cfg: Config = self._store.load()
        return [{"alias": n, "read_patterns": list(a.read_patterns)} for n, a in sorted(cfg.aliases.items())]

    def add(self, name: str, read_patterns: tuple[str, ...] = ()) -> AliasCfg:
        """Config is root-owned: a non-root caller gets ConfigError. The executor re-reads the file on mtime change."""
        cfg: Config = self._store.load()
        if name in cfg.aliases:
            raise ConfigError(f"alias {name!r} already exists", alias=name)
        draft = AliasCfg(read_patterns=read_patterns)
        new = cfg.model_copy(update={"aliases": {**cfg.aliases, name: draft}})
        self._validate(new)
        self._save(new)
        return draft

    def remove(self, name: str) -> str:
        cfg: Config = self._store.load()
        if name not in cfg.aliases:
            raise AliasNotAllowedError(f"alias {name!r} is not configured", alias=name)
        new = cfg.model_copy(update={"aliases": {k: v for k, v in cfg.aliases.items() if k != name}})
        self._validate(new)
        self._save(new)
        return f"removed {name}"

    def _save(self, cfg: Config) -> None:
        try:
            self._store.save(cfg)
        except PermissionError as e:
            raise ConfigError("config is root-owned: run with sudo") from e

    async def test(self, name: str) -> dict[str, Any]:
        """`ssh <alias> true` through the executor (needs the bridge ON)."""
        cfg: Config = self._store.load()
        if name not in cfg.aliases:
            raise AliasNotAllowedError(f"alias {name!r} is not configured", alias=name)
        r = await self._ssh.probe(name)
        return {"alias": name, "ok": r.exit_status == 0, "output": (r.stdout or r.stderr).strip()}
