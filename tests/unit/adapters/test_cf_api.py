"""CloudflareApiClient with httpx.MockTransport: idempotency, dry-run default, error handling."""
from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from csb.adapters.cf_api import DRY_RUN_AUD, CloudflareApiClient
from csb.config.schema import CLAUDE_REDIRECT_URI
from csb.errors import CloudflareApiError
from csb.ports import CloudflareApi

HOST = "csb.example.com"
ACCT = "acct1"
TOKEN = "tok-secret-value"


class FakeCf:
    def __init__(self, apps: list[dict[str, Any]] | None = None, portals: list[dict[str, Any]] | None = None):
        self.apps = apps or []
        self.portals = portals or []
        self.writes: list[tuple[str, str, Any]] = []
        self.auth: set[str] = set()

    def __call__(self, req: httpx.Request) -> httpx.Response:
        self.auth.add(req.headers.get("authorization", ""))
        path = req.url.path.removeprefix("/client/v4")
        body = json.loads(req.content) if req.content else None
        ok = lambda r: httpx.Response(200, json={"success": True, "errors": [], "result": r})  # noqa: E731
        if req.method != "GET":
            self.writes.append((req.method, path, body))
        if path == f"/accounts/{ACCT}/access/apps":
            if req.method == "GET":
                return ok(self.apps)
            app = {**body, "id": "app1", "aud": "aud123"}
            self.apps.append(app)
            return ok(app)
        if path == f"/accounts/{ACCT}/access/apps/app1" and req.method == "PUT":
            self.apps[0] = body
            return ok(body)
        if path == f"/accounts/{ACCT}/access/ai-controls/mcp/portals":
            if req.method == "GET":
                return ok(self.portals)
            self.portals.append(body)
            return ok(body)
        if path == f"/accounts/{ACCT}/access/organizations":
            return ok({"auth_domain": "myteam.cloudflareaccess.com"})
        return httpx.Response(403, json={"success": False, "errors": [{"message": "nope"}], "result": None})


def mk(fake: FakeCf, dry_run: bool = False) -> CloudflareApiClient:
    return CloudflareApiClient(TOKEN, ACCT, dry_run=dry_run,
                               client=httpx.AsyncClient(transport=httpx.MockTransport(fake)))


def test_conforms() -> None:
    assert isinstance(CloudflareApiClient(TOKEN, ACCT), CloudflareApi)


def test_dry_run_is_default() -> None:
    assert CloudflareApiClient(TOKEN, ACCT).dry_run is True


async def test_create_app_policy_oauth() -> None:
    f = FakeCf()
    aud = await mk(f).ensure_access_app(HOST, ["me@example.com"], True)
    assert aud == "aud123"
    (_, _, body), = f.writes
    assert body["domain"] == HOST and body["type"] == "self_hosted"
    pol, = body["policies"]
    assert pol["decision"] == "allow" and pol["include"] == [{"email": {"email": "me@example.com"}}]
    assert pol["require"] == [{"auth_method": {"auth_method": "mfa"}}]
    assert body["oauth_configuration"]["enabled"] is True
    assert CLAUDE_REDIRECT_URI in body["oauth_configuration"]["dynamic_client_registration"]["allowed_uris"]
    assert f.auth == {f"Bearer {TOKEN}"}


async def test_idempotent_second_run_no_writes() -> None:
    f = FakeCf()
    c = mk(f)
    await c.ensure_access_app(HOST, ["me@example.com"], True)
    f.writes.clear()
    assert await c.ensure_access_app(HOST, ["ME@example.com"], True) == "aud123"
    await c.ensure_mcp_portal(HOST, CLAUDE_REDIRECT_URI)
    await c.ensure_mcp_portal(HOST, CLAUDE_REDIRECT_URI)
    assert [w[0:2] for w in f.writes] == [("POST", f"/accounts/{ACCT}/access/ai-controls/mcp/portals")]


async def test_repairs_drifted_policy_and_oauth() -> None:
    f = FakeCf([{"id": "app1", "aud": "aud123", "domain": HOST,
                 "policies": [{"decision": "allow", "include": [{"everyone": {}}]}]}])
    await mk(f).ensure_access_app(HOST, ["me@example.com"], False)
    (m, _, body), = f.writes
    assert m == "PUT"
    assert body["policies"][0]["include"] == [{"email": {"email": "me@example.com"}}]
    assert "require" not in body["policies"][0]
    assert body["oauth_configuration"]["enabled"]


async def test_dry_run_sends_no_writes_and_records_plan() -> None:
    f = FakeCf()
    c = mk(f, dry_run=True)
    assert await c.ensure_access_app(HOST, ["me@example.com"], True) == DRY_RUN_AUD
    await c.ensure_mcp_portal(HOST, CLAUDE_REDIRECT_URI)
    assert f.writes == []
    assert c.planned and c.planned[0].startswith(f"POST /accounts/{ACCT}/access/apps")


async def test_get_aud_and_team_and_check_policy() -> None:
    f = FakeCf()
    c = mk(f)
    await c.ensure_access_app(HOST, ["me@example.com"], True)
    assert await c.get_aud_and_team(HOST) == ("aud123", "myteam.cloudflareaccess.com")
    chk = await c.check_policy(HOST)
    assert chk == {"exists": True, "emails": ["me@example.com"], "emails_only": True,
                   "require_mfa": True, "managed_oauth": True, "redirect_uri_allowed": True}
    assert await mk(FakeCf()).check_policy(HOST) == {"exists": False}
    with pytest.raises(CloudflareApiError):
        await mk(FakeCf()).get_aud_and_team(HOST)


async def test_api_error_does_not_leak_token() -> None:
    c = CloudflareApiClient(TOKEN, "other", dry_run=False,
                            client=httpx.AsyncClient(transport=httpx.MockTransport(FakeCf())))
    with pytest.raises(CloudflareApiError) as ei:
        await c.ensure_access_app(HOST, ["me@example.com"], True)
    assert TOKEN not in str(ei.value) and "403" in str(ei.value)


async def test_requires_email() -> None:
    with pytest.raises(CloudflareApiError):
        await mk(FakeCf()).ensure_access_app(HOST, [], True)
