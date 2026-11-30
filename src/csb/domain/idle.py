"""Idle auto-off rule (config bridge.idle_auto_off_minutes; 0 = disabled)."""
from __future__ import annotations


def idle_expired(last_activity: float, now: float, idle_minutes: int, pending_approvals: int = 0) -> bool:
    """True when the bridge should switch itself off. Pending approvals count as activity."""
    if idle_minutes <= 0 or pending_approvals > 0:
        return False
    return (now - last_activity) >= idle_minutes * 60
