"""Fakes for TotpVerifier and ClientMetadataFetcher honouring the ports contract."""
from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime

from csb.domain import totp
from csb.errors import ClientRegistrationError, ConfigError, TotpNotEnrolledError
from csb.ports import ClientMetadataDoc, TotpEnrolment


class FakeTotpVerifier:
    def __init__(self) -> None:
        self._secret: str | None = None
        self._confirmed = False
        self._label, self._account = "csb", "csb"

    def enrolled(self) -> bool:
        return self._secret is not None

    def confirmed(self) -> bool:
        return self._secret is not None and self._confirmed

    def enrol(self, *, label: str, account: str) -> TotpEnrolment:
        self._secret, self._confirmed, self._label, self._account = totp.b32(totp.new_secret()), False, label, account
        return TotpEnrolment(self._secret, totp.otpauth_uri(self._secret, label, account))

    def show_enrolment(self) -> TotpEnrolment:
        if self._secret is None:
            raise TotpNotEnrolledError("not enrolled")
        if self._confirmed:
            raise ConfigError("already confirmed")
        return TotpEnrolment(self._secret, totp.otpauth_uri(self._secret, self._label, self._account))

    def mark_confirmed(self) -> None:
        if self._secret is None:
            raise TotpNotEnrolledError("not enrolled")
        self._confirmed = True

    def match(self, code: str, at: datetime, window: int) -> int | None:
        if self._secret is None:
            raise TotpNotEnrolledError("not enrolled")
        return totp.match_step(totp.from_b32(self._secret), code, at, window)

    def code_at(self, at: datetime) -> str:  # test helper
        assert self._secret is not None
        return totp.hotp(totp.from_b32(self._secret), totp.step_at(at))


class FakeClientMetadataFetcher:
    def __init__(self, docs: Mapping[str, ClientMetadataDoc] | None = None) -> None:
        self.docs = dict(docs or {})
        self.calls: list[str] = []

    async def fetch(self, url: str) -> ClientMetadataDoc:
        self.calls.append(url)
        try:
            return self.docs[url]
        except KeyError:
            raise ClientRegistrationError("client metadata unavailable") from None
