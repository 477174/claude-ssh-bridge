"""ClientMetadataFetcher adapter: CIMD over https. Allowlisted URL only, no redirects, 5 s, <=5 KB, application/json, client_id == URL."""
from __future__ import annotations

import json
from collections.abc import Callable, Collection

import httpx

from csb.errors import ClientRegistrationError
from csb.ports import ClientMetadataDoc

MAX_BYTES = 5 * 1024
TIMEOUT_S = 5.0


class HttpClientMetadataFetcher:
    def __init__(self, client: httpx.AsyncClient, allowed: Collection[str], redirect_ok: Callable[[str], bool]) -> None:
        self._c = client
        self._allowed = frozenset(allowed)
        self._ok = redirect_ok

    async def fetch(self, url: str) -> ClientMetadataDoc:
        if url not in self._allowed or not url.startswith("https://"):
            raise ClientRegistrationError("client metadata url not allowlisted")
        try:
            async with self._c.stream("GET", url, headers={"Accept": "application/json"}, follow_redirects=False, timeout=TIMEOUT_S) as r:
                if r.status_code != 200:
                    raise ClientRegistrationError("client metadata fetch failed", status=r.status_code)
                if r.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
                    raise ClientRegistrationError("client metadata is not application/json")
                body = b""
                async for chunk in r.aiter_bytes():
                    body += chunk
                    if len(body) > MAX_BYTES:
                        raise ClientRegistrationError("client metadata too large")
        except httpx.HTTPError as e:
            raise ClientRegistrationError("client metadata fetch failed") from e
        try:
            d = json.loads(body)
            uris, name = d["redirect_uris"], d["client_name"]
            if d["client_id"] != url or not isinstance(name, str) or not name:
                raise ValueError
            if not isinstance(uris, list) or not uris or not all(isinstance(u, str) for u in uris):
                raise ValueError
        except (ValueError, KeyError, TypeError) as e:
            raise ClientRegistrationError("client metadata invalid") from e
        if not all(self._ok(u) for u in uris):
            raise ClientRegistrationError("client metadata redirect_uri not allowlisted")
        return ClientMetadataDoc(client_id=url, client_name=name, redirect_uris=tuple(uris))
