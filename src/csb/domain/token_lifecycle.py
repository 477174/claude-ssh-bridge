"""Opaque token helpers and the single pure refresh decision both store adapters call inside their transaction.
Arguments are duck-typed (ports.Grant / ports.TokenRecord); domain may not import ports."""
from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timedelta
from typing import Any, Literal

from csb.domain.redirects import resources_equal

RotateOutcome = Literal["ok", "unknown", "expired", "revoked", "reuse", "reuse_in_grace"]


def new_secret() -> str:
    return secrets.token_urlsafe(32)


def hash_secret(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def grant_active(grant: Any, now: datetime) -> bool:
    return grant.revoked_at is None and now < grant.expires_at


def refresh_decision(token: Any | None, grant: Any | None, now: datetime, grace_s: int) -> RotateOutcome:
    if token is None or grant is None or token.kind != "refresh":
        return "unknown"
    if grant.revoked_at is not None or token.status == "revoked":
        return "revoked"
    if now >= grant.expires_at or now >= token.expires_at:
        return "expired"
    if token.status == "used":
        if grace_s > 0 and token.used_at is not None and now - token.used_at <= timedelta(seconds=grace_s):
            return "reuse_in_grace"
        return "reuse"
    return "ok"


def access_valid(token: Any, grant: Any, now: datetime, resource: str) -> bool:
    return (
        token.kind == "access"
        and token.status == "active"
        and now < token.expires_at
        and grant_active(grant, now)
        and resources_equal(grant.resource, resource)
    )
