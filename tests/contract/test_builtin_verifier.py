"""BuiltinAccessVerifier / builtin_extractor against a stub OAuthService (fail-closed contract)."""
from __future__ import annotations

from datetime import UTC, datetime

import pytest

from csb.adapters.builtin_verifier import BuiltinAccessVerifier, builtin_extractor
from csb.errors import AccessDeniedError, InvalidTokenError, OAuthStoreError
from csb.ports import AccessClaims, AccessVerifier

RES = "https://csb.example.com/mcp"


class Svc:
    def __init__(self, result: object) -> None:
        self.result, self.calls = result, []

    def canonical_resource(self) -> str:
        return RES

    async def verify_access(self, token: str) -> AccessClaims:
        self.calls.append(token)
        if isinstance(self.result, BaseException):
            raise self.result
        return self.result  # type: ignore[return-value]


def claims(aud: tuple[str, ...] = (RES,)) -> AccessClaims:
    return AccessClaims("owner", "owner", aud, "https://csb.example.com", datetime(2030, 1, 1, tzinfo=UTC))


def test_is_access_verifier():
    v = BuiltinAccessVerifier(Svc(claims()))  # type: ignore[arg-type]
    assert isinstance(v, AccessVerifier) and v.provider == "builtin"


async def test_valid_and_calls_service_every_time():
    s = Svc(claims())
    v = BuiltinAccessVerifier(s)  # type: ignore[arg-type]
    assert (await v.verify("t")).subject == "owner"
    await v.verify("t")
    assert s.calls == ["t", "t"]


@pytest.mark.parametrize("exc", [InvalidTokenError("x"), OAuthStoreError("db"), RuntimeError("boom"), KeyError("k")])
async def test_failures_are_invalid_token(exc):
    with pytest.raises(InvalidTokenError):
        await BuiltinAccessVerifier(Svc(exc)).verify("t")  # type: ignore[arg-type]


async def test_service_access_denied_becomes_invalid_token():
    with pytest.raises(InvalidTokenError):
        await BuiltinAccessVerifier(Svc(AccessDeniedError("no"))).verify("t")  # type: ignore[arg-type]


@pytest.mark.parametrize("aud", [(), ("https://other.example.com/mcp",), ("https://csb.example.com/mcp/",)])
async def test_wrong_audience_rejected(aud):
    with pytest.raises(InvalidTokenError):
        await BuiltinAccessVerifier(Svc(claims(aud))).verify("t")  # type: ignore[arg-type]


@pytest.mark.parametrize(("hdr", "want"), [
    ({"authorization": "Bearer abc"}, "abc"), ({"authorization": "bearer abc"}, "abc"), ({"authorization": "BEARER  abc "}, "abc"),
    ({"authorization": "Basic abc"}, None), ({"authorization": "Bearer"}, None), ({"authorization": "Bearer "}, None),
    ({}, None), ({"cf-access-jwt-assertion": "abc"}, None)])
def test_extractor(hdr, want):
    assert builtin_extractor(hdr) == want
