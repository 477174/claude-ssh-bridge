"""Fake OAuthService + runtime wiring for CLI tests."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

from csb.errors import ConfigError, ConsentNotFoundError, SessionNotFoundError
from csb.ports import AuthTxn, Grant, SessionView, TotpEnrolment

NOW = datetime(2026, 1, 1, tzinfo=UTC)
SECRET = "JBSWY3DPEHPK3PXP"
URI = "otpauth://totp/csb:owner?secret=JBSWY3DPEHPK3PXP&issuer=csb"


class FakeOAuth:
    def __init__(self) -> None:
        g = Grant("g1234567890", "cid1", "owner", ("csb",), "https://h/mcp", NOW, NOW + timedelta(days=30))
        self.grants = [SessionView(g, "Claude", "cimd")]
        self.txns = [AuthTxn("t" * 40, "c", "cid1", "https://claude.ai/api/mcp/auth_callback", True, "x", ("csb",), None,
                             "https://h/mcp", NOW, NOW + timedelta(minutes=5), "pending", "K7QM-2XPD", True)]
        self.enrolled = self.confirmed = False
        self.calls: list[tuple[Any, ...]] = []
        self.good_code = "123456"

    async def list_sessions(self) -> list[SessionView]:
        return self.grants

    async def pending_consents(self) -> list[AuthTxn]:
        return self.txns

    async def revoke(self, target: str, *, actor: str) -> int:
        self.calls.append(("revoke", target))
        if target != "all" and not any(target in (v.grant.grant_id, v.grant.client_id) or v.grant.grant_id.startswith(target) for v in self.grants):
            raise SessionNotFoundError("none")
        return len(self.grants)

    async def approve_consent(self, code: str, *, actor: str) -> AuthTxn:
        if code.replace("-", "").upper() != "K7QM2XPD":
            raise ConsentNotFoundError("unknown")
        self.calls.append(("consent", code))
        return self.txns[0]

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
    o = FakeOAuth()
    rt.oauth_service = lambda _cfg=None: o
    orig = rt.run_op

    async def run_op(app_: Any, op: str, args: Any = None) -> Any:
        if op == "totp_show":
            if o.confirmed or not o.enrolled:
                raise ConfigError("not available")
            return {"secret_b32": SECRET, "otpauth_uri": URI}
        if op == "consent":
            o.calls.append(("deny", args["code"]))
            return {}
        return await orig(app_, op, args)
    rt.run_op = run_op
    return o


__all__ = ["SimpleNamespace", "wire"]
