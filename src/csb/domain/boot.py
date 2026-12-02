"""Boot identity: ON state is only valid for the boot it was set in (a reboot always comes up OFF)."""
from __future__ import annotations

from pathlib import Path

BOOT_ID_PATH = Path("/proc/sys/kernel/random/boot_id")


def current_boot_id(path: Path = BOOT_ID_PATH) -> str | None:
    try:
        return path.read_text().strip() or None
    except OSError:
        return None


def same_boot(recorded: object, current: str | None) -> bool:
    """False when either side is missing: an unknown boot is never trusted."""
    return isinstance(recorded, str) and bool(recorded) and recorded == current
