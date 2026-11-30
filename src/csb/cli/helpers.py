"""Shared command helpers."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from csb.cli.state import State, error_from_reply
from csb.config import drift
from csb.config.loader import expand
from csb.config.schema import Config
from csb.errors import ConfigError

MIN_ID_PREFIX = 6


def ingress_enabled(state: dict[str, Any] | Any) -> bool:
    return bool(state.get("enabled")) and not state.get("panic_locked") and not state.get("unreadable")


def apply_artefacts(st: State, cfg: Config, *, dry_run: bool = False) -> list[str]:
    state = dict(st.svc.store.read_state())
    return drift.apply(cfg, st.svc.store.state_dir(), ingress_enabled=ingress_enabled(state), dry_run=dry_run)


def drift_list(st: State, cfg: Config) -> list[str]:
    state = dict(st.svc.store.read_state())
    return drift.detect_drift(cfg, st.svc.store.state_dir(), ingress_enabled=ingress_enabled(state))


def pub_path(cfg: Config) -> Path:
    p = expand(cfg.ssh.key_path)
    return p.with_name(p.name + ".pub")


def read_pub(cfg: Config) -> str:
    p = pub_path(cfg)
    try:
        return p.read_text(encoding="utf-8").strip()
    except OSError as e:
        raise ConfigError(f"bridge public key not found at {p}; run `csb key generate`") from e


async def ctl(st: State, op: str, args: dict[str, Any] | None = None) -> Any | None:
    """Control-socket call. None => no daemon. Daemon-side errors become typed CsbErrors."""
    reply = await st.svc.control(op, args)
    if reply is None:
        return None
    if not reply.get("ok"):
        raise error_from_reply(dict(reply.get("error") or {}))
    return reply.get("data")


def check_prefix(prefix: str) -> str:
    if len(prefix) < MIN_ID_PREFIX:
        raise ConfigError(f"approval id prefix must be at least {MIN_ID_PREFIX} characters")
    return prefix
