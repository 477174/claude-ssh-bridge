"""AccessVerifier for auth.provider="builtin": opaque bearer tokens checked against the OAuth store on EVERY request. Fail closed."""
from __future__ import annotations

from collections.abc import Mapping

from csb.errors import InvalidTokenError
from csb.ports import AccessClaims, OAuthService


class BuiltinAccessVerifier:
    provider = "builtin"

    def __init__(self, service: OAuthService) -> None:
        self._service = service

    async def verify(self, jwt: str) -> AccessClaims:  # name fixed by the AccessVerifier port; the value is an opaque token
        try:
            claims = await self._service.verify_access(jwt)
            if self._service.canonical_resource() not in claims.audience:  # belt and braces on top of the service check
                raise InvalidTokenError("wrong audience")
            return claims
        except InvalidTokenError:
            raise
        except Exception as exc:  # noqa: BLE001  # store error, service bug, anything: deny
            raise InvalidTokenError("token rejected") from exc


def builtin_extractor(headers: Mapping[str, str]) -> str | None:
    """`Authorization: Bearer <token>` only (RFC 6750 §2.1; never query string)."""
    scheme, _, value = headers.get("authorization", "").partition(" ")
    value = value.strip()
    return value if scheme.lower() == "bearer" and value else None
