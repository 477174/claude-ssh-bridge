"""Alias admin: add (scan + confirm + pin), remove, list, test (probe)."""
from __future__ import annotations

from collections.abc import Awaitable, Callable, Sequence
from typing import Any

from csb.config.schema import AliasCfg, Config
from csb.errors import AliasNotAllowedError, ConfigError, UserAbortError
from csb.ports import ConfigStore, SshExecutor

Scanner = Callable[[str, AliasCfg], Awaitable[tuple[str, str]]]  # (name, draft) -> (known_hosts_line, fingerprint)
Confirm = Callable[[str, str], Awaitable[bool]]  # (alias, fingerprint) -> accepted


class AliasAdmin:
    def __init__(self, *, store: ConfigStore, scan: Scanner, ssh: SshExecutor,
                 validate: Callable[[Config], None], apply: Callable[[Config], Sequence[str]]) -> None:
        self._store, self._scan, self._ssh, self._validate, self._apply = store, scan, ssh, validate, apply

    def list(self) -> list[dict[str, Any]]:
        cfg: Config = self._store.load()
        return [{"alias": n, "host": a.host, "user": a.user, "port": a.port, "fingerprint": a.host_key_fingerprint,
                 "egress_cidrs": list(a.egress_cidrs), "read_without_approval": a.read_without_approval,
                 "allow_any_source": a.allow_any_source} for n, a in sorted(cfg.aliases.items())]

    async def add(self, name: str, draft: AliasCfg, *, confirm: Confirm, expected_fingerprint: str | None = None) -> AliasCfg:
        """`draft` carries host/user/port/proxy_jump/egress (host_key fields are placeholders). The scanned fingerprint must be
        confirmed (`confirm`, or equals `expected_fingerprint` from --yes-fingerprint) before anything is pinned."""
        cfg: Config = self._store.load()
        if name in cfg.aliases:
            raise ConfigError(f"alias {name!r} already exists", alias=name)
        line, fp = await self._scan(name, draft)
        if not (fp == expected_fingerprint or await confirm(name, fp)):
            raise UserAbortError("host key fingerprint not confirmed", alias=name)
        key = " ".join(line.split()[-2:])
        pinned = draft.model_copy(update={"host_key": key, "host_key_fingerprint": fp})
        new = cfg.model_copy(update={"aliases": {**cfg.aliases, name: pinned}})
        self._validate(new)
        self._store.save(new)
        self._apply(new)
        return pinned

    def remove(self, name: str) -> str:
        cfg: Config = self._store.load()
        if name not in cfg.aliases:
            raise AliasNotAllowedError(f"alias {name!r} is not configured", alias=name)
        new = cfg.model_copy(update={"aliases": {k: v for k, v in cfg.aliases.items() if k != name}})
        self._validate(new)
        self._store.save(new)
        self._apply(new)
        return f"removed {name}; run `csb target uninstall {name}` to remove the key/gate from the target"

    async def test(self, name: str) -> dict[str, Any]:
        cfg: Config = self._store.load()
        if name not in cfg.aliases:
            raise AliasNotAllowedError(f"alias {name!r} is not configured", alias=name)
        r = await self._ssh.probe(name)
        return {"alias": name, "ok": r.exit_status == 0 and r.stdout.startswith("csb-gate ok"), "output": r.stdout.strip()}
