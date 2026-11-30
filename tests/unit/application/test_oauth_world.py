"""Harness: OAuthServiceImpl on FakeOAuthStore/FakeTotpVerifier/FakeEventBus (no adapters). Not a test module."""
from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import parse_qs, urlsplit

from csb import events as ev
from csb.application.oauth_service import OAuthServiceImpl
from csb.config.schema import (
    CLAUDE_CLIENT_METADATA_URL,
    CLAUDE_REDIRECT_URI,
    AuthCfg,
    BuiltinAuthCfg,
    Config,
)
from csb.domain import pkce
from csb.ports import (
    ClientMetadataDoc,
    ClientRegistrationRequest,
    IssuedTokens,
    LoginResult,
    OAuthClient,
)
from tests.fakes.oauth_small import FakeClientMetadataFetcher, FakeTotpVerifier
from tests.fakes.oauth_store import FakeOAuthStore
from tests.fakes.ports import FakeClock, FakeEventBus
from tests.fakes.samples import sample_config

VERIFIER = "v" * 50
CHALLENGE = pkce.s256(VERIFIER)
HOST = "csb.example.com"
RESOURCE = f"https://{HOST}/mcp"


def make_cfg(**builtin: object) -> Config:
    return sample_config(auth=AuthCfg(provider="builtin", builtin=BuiltinAuthCfg(**builtin)))  # type: ignore[arg-type]


@dataclass
class W:
    svc: OAuthServiceImpl
    store: FakeOAuthStore
    totp: FakeTotpVerifier
    fetcher: FakeClientMetadataFetcher
    bus: FakeEventBus
    clock: FakeClock
    cfg: Config

    def events(self, cls: type) -> list:
        return [e for e in self.bus.published if isinstance(e, cls)]

    async def dcr(self, uri: str = CLAUDE_REDIRECT_URI, name: str = "Claude") -> OAuthClient:
        return await self.svc.register_client(ClientRegistrationRequest(name, (uri,), "client_secret_basic", ("authorization_code",), None))

    async def begin(self, client: OAuthClient | None = None, **kw):
        client = client or await self.dcr()
        args = {"client": client, "redirect_uri": CLAUDE_REDIRECT_URI, "explicit": True, "code_challenge": CHALLENGE, "scopes": (), "state": "st", "resource": None}
        args.update(kw)
        return await self.svc.begin_authorization(**args)  # type: ignore[arg-type]

    def code(self) -> str:
        return self.totp.code_at(self.clock.now())

    async def login(self, txn, code: str | None = None) -> LoginResult:
        return await self.svc.submit_login(txn_id=txn.txn_id, csrf=txn.csrf, code=code or self.code(), remote_addr=None)

    async def full_login(self, consent: bool = False) -> tuple[OAuthClient, str]:
        """begin -> (consent) -> login -> redirect; returns (client, auth code)."""
        c = await self.dcr()
        txn = await self.begin(c)
        if txn.consent == "pending":
            await self.svc.approve_consent(txn.consent_code or "", actor="t")
        self.clock.advance(30)  # each login needs its own TOTP step (replay protection)
        r = await self.login(txn)
        assert r.status == "redirect", r
        return c, auth_code(r)

    async def tokens(self) -> tuple[OAuthClient, IssuedTokens]:
        c, code = await self.full_login()
        return c, await self.svc.exchange_code(c.client_id, code)


def auth_code(r: LoginResult) -> str:
    assert r.redirect_url
    return parse_qs(urlsplit(r.redirect_url).query)["code"][0]


def make_world(*, fetch_docs: dict[str, ClientMetadataDoc] | None = None, enrol: bool = True, **builtin: object) -> W:
    cfg = make_cfg(**builtin)
    clock, store, totp, bus = FakeClock(), FakeOAuthStore(), FakeTotpVerifier(), FakeEventBus()
    fetcher = FakeClientMetadataFetcher(fetch_docs)
    if enrol:
        totp.enrol(label="csb", account=HOST)
        totp.mark_confirmed()
    return W(OAuthServiceImpl(cfg, store, totp, fetcher, bus, clock), store, totp, fetcher, bus, clock, cfg)


CLAUDE_DOC = ClientMetadataDoc(CLAUDE_CLIENT_METADATA_URL, "Claude", (CLAUDE_REDIRECT_URI,))
__all__ = ["CHALLENGE", "CLAUDE_DOC", "HOST", "RESOURCE", "VERIFIER", "W", "auth_code", "ev", "make_world"]
