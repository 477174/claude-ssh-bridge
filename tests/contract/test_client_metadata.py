"""ClientMetadataFetcher contract: fake and https adapter (httpx.MockTransport)."""
from __future__ import annotations

import json

import httpx
import pytest

from csb.adapters.client_metadata_http import MAX_BYTES, HttpClientMetadataFetcher
from csb.errors import ClientRegistrationError
from csb.ports import ClientMetadataDoc, ClientMetadataFetcher
from tests.fakes.oauth_small import FakeClientMetadataFetcher

URL = "https://claude.ai/oauth/mcp-oauth-client-metadata"
CB = "https://claude.ai/api/mcp/auth_callback"
DOC = {"client_id": URL, "client_name": "Claude", "redirect_uris": [CB], "token_endpoint_auth_method": "none"}


def fetcher(handler, allowed=(URL,), ok=lambda u: u == CB):
    return HttpClientMetadataFetcher(httpx.AsyncClient(transport=httpx.MockTransport(handler)), allowed, ok)


def json_resp(d, status=200, ct="application/json", **kw):
    return httpx.Response(status, content=json.dumps(d).encode() if not isinstance(d, bytes) else d, headers={"content-type": ct}, **kw)


async def test_fake_contract():
    exp = ClientMetadataDoc(URL, "Claude", (CB,))
    f = FakeClientMetadataFetcher({URL: exp})
    assert isinstance(f, ClientMetadataFetcher) and await f.fetch(URL) == exp
    with pytest.raises(ClientRegistrationError):
        await f.fetch("https://x.example/y")


async def test_http_ok_sends_no_credentials():
    seen = []
    def h(req):
        seen.append(req)
        return json_resp(DOC, ct="application/json; charset=utf-8")
    f = fetcher(h)
    assert isinstance(f, ClientMetadataFetcher)
    assert await f.fetch(URL) == ClientMetadataDoc(URL, "Claude", (CB,))
    assert len(seen) == 1 and "authorization" not in seen[0].headers and "cookie" not in seen[0].headers


async def test_not_allowlisted_never_fetched():
    called = []
    f = fetcher(lambda r: called.append(r) or json_resp(DOC))
    for u in ("https://evil.example/x", URL + "/", "http://claude.ai/oauth/mcp-oauth-client-metadata", "http://127.0.0.1/x"):
        with pytest.raises(ClientRegistrationError):
            await f.fetch(u)
    assert called == []


async def test_http_scheme_refused_even_if_allowlisted():
    u = "http://claude.ai/x"
    with pytest.raises(ClientRegistrationError):
        await fetcher(lambda r: json_resp(DOC), allowed=(u,)).fetch(u)


async def test_redirect_refused():
    f = fetcher(lambda r: httpx.Response(302, headers={"location": "https://evil.example/doc"}))
    with pytest.raises(ClientRegistrationError):
        await f.fetch(URL)


@pytest.mark.parametrize("resp", [
    lambda: httpx.Response(404), lambda: httpx.Response(500),
    lambda: json_resp(DOC, ct="text/html"), lambda: json_resp(DOC, ct="text/plain"),
    lambda: json_resp({**DOC, "client_id": "https://other.example/x"}),
    lambda: json_resp({k: v for k, v in DOC.items() if k != "client_id"}),
    lambda: json_resp({k: v for k, v in DOC.items() if k != "client_name"}),
    lambda: json_resp({**DOC, "client_name": ""}),
    lambda: json_resp({**DOC, "client_name": 5}),
    lambda: json_resp({**DOC, "redirect_uris": []}),
    lambda: json_resp({**DOC, "redirect_uris": CB}),
    lambda: json_resp({**DOC, "redirect_uris": [CB, 7]}),
    lambda: json_resp({**DOC, "redirect_uris": [CB, "https://evil.example/cb"]}),
    lambda: json_resp(b"not json"), lambda: json_resp([DOC]), lambda: json_resp(b"null"),
    lambda: json_resp({**DOC, "pad": "x" * MAX_BYTES}),
])
async def test_bad_documents_rejected(resp):
    with pytest.raises(ClientRegistrationError):
        await fetcher(lambda r: resp()).fetch(URL)


async def test_size_cap_enforced_while_streaming():
    async def chunks():
        for _ in range(100):
            yield b"x" * 1024
    f = fetcher(lambda r: httpx.Response(200, headers={"content-type": "application/json"}, content=chunks()))
    with pytest.raises(ClientRegistrationError):
        await f.fetch(URL)


async def test_transport_error_wrapped():
    def h(r): raise httpx.ConnectTimeout("boom")
    with pytest.raises(ClientRegistrationError):
        await fetcher(h).fetch(URL)
