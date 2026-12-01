"""Idle auto-off rule (config bridge.idle_auto_off_minutes; 0 = disabled)."""
from __future__ import annotations


def idle_elapsed_s(last_mono: float, now_mono: float, last_wall: float, now_wall: float) -> float:
    """H5: monotonic time stops while the host/VM is suspended; wall time does not. Take the larger delta
    (a negative wall jump, e.g. NTP step back, is ignored; so is a negative monotonic delta)."""
    return max(0.0, now_mono - last_mono, now_wall - last_wall)


def idle_expired(last_activity: float, now: float, idle_minutes: int, pending_approvals: int = 0) -> bool:
    """True when the bridge should switch itself off. Pending approvals count as activity."""
    if idle_minutes <= 0 or pending_approvals > 0:
        return False
    return (now - last_activity) >= idle_minutes * 60
