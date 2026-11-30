"""Shared command helpers."""
from __future__ import annotations

from typing import Any

from csb.cli.state import State
from csb.config import drift
from csb.config.schema import Config
from csb.errors import ConfigError

MIN_ID_PREFIX = 6


def ingress_enabled(state: Any) -> bool:
    return bool(state.get("enabled")) and not state.get("panic_locked") and not state.get("unreadable")


def apply_artefacts(st: State, cfg: Config, *, dry_run: bool = False) -> list[str]:
    """Regenerate ssh config / known_hosts / cloudflared.yml (the only writer; same call ConfigApply wraps)."""
    state = dict(st.store.read_state())
    return drift.apply(cfg, st.store.state_dir(), ingress_enabled=ingress_enabled(state), dry_run=dry_run)


def drift_list(st: State, cfg: Config) -> list[str]:
    state = dict(st.store.read_state())
    return drift.detect_drift(cfg, st.store.state_dir(), ingress_enabled=ingress_enabled(state))


def check_prefix(prefix: str) -> str:
    if len(prefix) < MIN_ID_PREFIX:
        raise ConfigError(f"approval id prefix must be at least {MIN_ID_PREFIX} characters")
    return prefix
