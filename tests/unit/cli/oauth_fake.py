"""Fake OAuthService + runtime wiring for CLI tests."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

from csb.errors import ConfigError, SessionNotFoundError
from csb.ports import Grant, SessionView, TotpEnrolment

NOW = datetime(2026, 1, 1, tzinfo=UTC)
SECRET = "JBSWY3DPEHPK3PXP"
URI = "otpauth://totp/csb:owner?secret=JBSWY3DPEHPK3PXP&issuer=csb"


class FakeOAuth:
    def __init__(self) -> None:
        g = Grant("g1234567890", "cid1", "owner", ("csb",), "https://h/mcp", NOW, NOW + timedelta(days=30))
        self.grants = [SessionView(g, "Claude", "cimd")]
        self.enrolled = self.confirmed = False
        self.calls: list[tuple[Any, ...]] = []
        self.good_code = "123456"

    async def list_sessions(self) -> list[SessionView]:
        return self.grants

    async def revoke(self, target: str, *, actor: str) -> int:
        self.calls.append(("revoke", target))
        if target != "all" and not any(target in (v.grant.grant_id, v.grant.client_id) or v.grant.grant_id.startswith(target) for v in self.grants):
            raise SessionNotFoundError("none")
        return len(self.grants)

    async def totp_enrol(self, *, reset: bool, actor: str) -> TotpEnrolment:
        if self.confirmed and not reset:
            raise ConfigError("already confirmed; use reset")
        self.calls.append(("enrol", reset))
        self.enrolled, self.confirmed = True, False
        return TotpEnrolment(SECRET, URI)

    async def totp_confirm(self, code: str) -> bool:
        self.confirmed = code == self.good_code
        return self.confirmed

    async def unlock(self) -> None:
        self.calls.append(("unlock",))


def wire(rt: Any) -> FakeOAuth:
    """Dispatches the OAuth control ops (same names/shapes as composition.oauth_ops) to FakeOAuth."""
    o = FakeOAuth()
    rt.oauth_service = lambda _cfg=None: o
    orig = rt.run_op

    def iso(d: Any) -> str | None:
        return d.isoformat() if d else None

    async def run_op(app_: Any, op: str, args: Any = None) -> Any:
        a = args or {}
        match op:
            case "sessions":
                return [{"grant_id": v.grant.grant_id, "client_id": v.grant.client_id, "client_name": v.client_name, "client_kind": v.client_kind,
                         "created_at": iso(v.grant.created_at), "expires_at": iso(v.grant.expires_at),
                         "last_used_at": iso(v.grant.last_used_at), "revoked_at": iso(v.grant.revoked_at)} for v in await o.list_sessions()]
            case "clients":
                return []
            case "revoke":
                return {"revoked": await o.revoke(str(a.get("target", "")), actor="t")}
            case "unlock":
                await o.unlock()
                return {"unlocked": True}
            case "totp_enroll" | "totp_reset":
                e = await o.totp_enrol(reset=op == "totp_reset" or bool(a.get("reset")), actor="t")
                return {"secret_b32": e.secret_b32, "otpauth_uri": e.otpauth_uri}
            case "totp_confirm":
                return {"confirmed": await o.totp_confirm(str(a.get("code", "")))}
            case "totp_show_uri":
                if o.confirmed or not o.enrolled:
                    raise ConfigError("not available")
                return {"secret_b32": SECRET, "otpauth_uri": URI}
        return await orig(app_, op, args)
    rt.run_op = run_op
    return o


__all__ = ["SimpleNamespace", "wire"]
