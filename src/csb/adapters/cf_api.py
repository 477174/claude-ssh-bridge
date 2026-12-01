"""Cloudflare API client (CloudflareApi port). Optional; used by the CLI only, never by the server.

Official endpoints (verified on developers.cloudflare.com):
- Access apps  GET/POST /accounts/{account_id}/access/apps (list filter `domain`), GET/PUT .../access/apps/{app_id}
  https://developers.cloudflare.com/api/resources/zero_trust/subresources/access/subresources/applications/methods/create/
- Managed OAuth = `oauth_configuration` on the Access app (enabled, dynamic_client_registration.
  {enabled, allow_any_on_localhost, allow_any_on_loopback, allowed_uris}, grant.{access_token_lifetime, session_duration}):
  https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/managed-oauth/
- MCP portals GET/POST /accounts/{account_id}/access/ai-controls/mcp/portals (body: name, hostname):
  https://developers.cloudflare.com/cloudflare-one/access-controls/ai-controls/mcp-portals/
- Org team domain GET /accounts/{account_id}/access/organizations (`auth_domain`):
  https://developers.cloudflare.com/api/resources/zero_trust/subresources/organizations/

- Tunnels (WP-D, H4): GET /accounts/{account_id}/cfd_tunnel?name=&is_deleted=false (list),
  PATCH /accounts/{account_id}/cfd_tunnel/{tunnel_id} body {"tunnel_secret": <base64, >=32 bytes>} ("Sets the password
  required to run a locally-managed tunnel"; the new secret replaces the old one), and
  DELETE /accounts/{account_id}/cfd_tunnel/{tunnel_id}/connections (cleans up stale connections):
  https://developers.cloudflare.com/api/resources/zero_trust/subresources/tunnels/subresources/cloudflared/methods/edit/
  https://developers.cloudflare.com/api/resources/zero_trust/subresources/tunnels/subresources/cloudflared/subresources/connections/methods/delete/
  Scope: Account "Cloudflare Tunnel: Edit". Verified against the official cloudflare-typescript SDK
  (CloudflaredEditParams.tunnel_secret, connections.delete) generated from the API schema.

Least-privilege token scopes (Account level): "Access: Apps and Policies Write" (apps, policies,
managed OAuth, MCP portals) and "Access: Organizations, Identity Providers, and Groups Read" (team domain).
See docs/cloudflare-api-scopes.md. Token is sent only in the Authorization header; never logged.

Dry-run is the DEFAULT: reads are performed, writes are NOT sent; intended changes accumulate in
`planned` (list of "METHOD path" + body summary) for the caller to print.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

import httpx

from csb.config.schema import CLAUDE_REDIRECT_URI
from csb.errors import CloudflareApiError

API_BASE = "https://api.cloudflare.com/client/v4"
DRY_RUN_AUD = "<dry-run:aud-unknown>"


class CloudflareApiClient:
    def __init__(self, token: str, account_id: str | None = None, *, dry_run: bool = True,
                 client: httpx.AsyncClient | None = None, timeout_s: float = 15.0) -> None:
        self._account = account_id
        self.dry_run = dry_run
        self.planned: list[str] = []
        self._http = client or httpx.AsyncClient(timeout=timeout_s)
        self._headers = {"Authorization": f"Bearer {token}"}

    async def aclose(self) -> None:
        await self._http.aclose()

    # -- transport
    async def _call(self, method: str, path: str, *, json: Any = None,
                    params: Mapping[str, str] | None = None) -> Any:
        try:
            r = await self._http.request(method, API_BASE + path, headers=self._headers,
                                         json=json, params=params)
        except httpx.HTTPError as e:
            raise CloudflareApiError(f"{method} {path}: {type(e).__name__}") from e
        try:
            body = r.json()
        except ValueError:
            body = {}
        if r.status_code >= 400 or not body.get("success", False):
            errs = "; ".join(str(e.get("message", e)) for e in body.get("errors", []) if isinstance(e, dict))
            raise CloudflareApiError(f"{method} {path}: HTTP {r.status_code} {errs}".strip(),
                                     status=r.status_code)
        return body.get("result")

    async def _write(self, method: str, path: str, body: Mapping[str, Any]) -> Any:
        if self.dry_run:
            self.planned.append(f"{method} {path} keys={sorted(body)}")
            return None
        return await self._call(method, path, json=body)

    async def _acct(self) -> str:
        if self._account is None:
            res = await self._call("GET", "/accounts")
            if not res or len(res) != 1:
                raise CloudflareApiError("account_id required (token sees 0 or several accounts)")
            self._account = str(res[0]["id"])
        return self._account

    # -- desired state
    @staticmethod
    def _desired_policies(emails: Sequence[str], require_mfa: bool) -> list[dict[str, Any]]:
        pol: dict[str, Any] = {
            "name": "csb-owner",
            "decision": "allow",
            "include": [{"email": {"email": e}} for e in emails],
        }
        if require_mfa:
            pol["require"] = [{"auth_method": {"auth_method": "mfa"}}]
        return [pol]

    @staticmethod
    def _oauth(existing: Mapping[str, Any] | None, redirect_uri: str) -> dict[str, Any]:
        o: dict[str, Any] = dict(existing or {})
        dcr = dict(o.get("dynamic_client_registration") or {})
        uris = list(dcr.get("allowed_uris") or [])
        if redirect_uri not in uris:
            uris.append(redirect_uri)
        dcr.update(enabled=True, allowed_uris=uris)
        o.update(enabled=True, dynamic_client_registration=dcr)
        return o

    @staticmethod
    def _oauth_ok(app: Mapping[str, Any], redirect_uri: str) -> bool:
        o = app.get("oauth_configuration") or {}
        dcr = o.get("dynamic_client_registration") or {}
        return bool(o.get("enabled") and redirect_uri in (dcr.get("allowed_uris") or []))

    @staticmethod
    def _policies_ok(app: Mapping[str, Any], emails: Sequence[str], require_mfa: bool) -> bool:
        pols = [p for p in app.get("policies") or [] if isinstance(p, dict)]
        if len(pols) != 1 or pols[0].get("decision") != "allow":
            return False
        p = pols[0]
        got = sorted(i["email"]["email"].lower() for i in p.get("include") or []
                     if isinstance(i, dict) and "email" in i)
        only_emails = len(got) == len(p.get("include") or [])
        mfa = any("auth_method" in r for r in p.get("require") or [] if isinstance(r, dict))
        return only_emails and got == sorted(e.lower() for e in emails) and mfa == require_mfa

    async def _find_app(self, hostname: str) -> dict[str, Any] | None:
        acct = await self._acct()
        apps = await self._call("GET", f"/accounts/{acct}/access/apps",
                                params={"domain": hostname, "exact": "true"})
        for a in apps or []:
            if a.get("domain") == hostname:
                return dict(a)
        return None

    # -- port
    async def ensure_access_app(self, hostname: str, emails: Sequence[str], require_mfa: bool) -> str:
        """Create/update self-hosted app + owner-only policy + Managed OAuth. Returns AUD tag."""
        if not emails:
            raise CloudflareApiError("at least one owner email required")
        acct = await self._acct()
        app = await self._find_app(hostname)
        if app is None:
            body = {
                "name": f"csb {hostname}", "domain": hostname, "type": "self_hosted",
                "session_duration": "24h",
                "policies": self._desired_policies(emails, require_mfa),
                "oauth_configuration": self._oauth(None, CLAUDE_REDIRECT_URI),
            }
            res = await self._write("POST", f"/accounts/{acct}/access/apps", body)
            return str(res["aud"]) if res else DRY_RUN_AUD
        update = dict(app)
        changed = False
        if not self._policies_ok(app, emails, require_mfa):
            update["policies"] = self._desired_policies(emails, require_mfa)
            changed = True
        if not self._oauth_ok(app, CLAUDE_REDIRECT_URI):
            update["oauth_configuration"] = self._oauth(app.get("oauth_configuration"), CLAUDE_REDIRECT_URI)
            changed = True
        if changed:
            await self._write("PUT", f"/accounts/{acct}/access/apps/{app['id']}", update)
        return str(app["aud"])

    async def ensure_mcp_portal(self, hostname: str, redirect_uri: str) -> None:
        """Ensure redirect_uri is allowed by the app's Managed OAuth and a portal exists for hostname."""
        acct = await self._acct()
        app = await self._find_app(hostname)
        if app is not None and not self._oauth_ok(app, redirect_uri):
            update = dict(app)
            update["oauth_configuration"] = self._oauth(app.get("oauth_configuration"), redirect_uri)
            await self._write("PUT", f"/accounts/{acct}/access/apps/{app['id']}", update)
        portals = await self._call("GET", f"/accounts/{acct}/access/ai-controls/mcp/portals")
        if any(p.get("hostname") == hostname for p in portals or []):
            return
        await self._write("POST", f"/accounts/{acct}/access/ai-controls/mcp/portals",
                          {"name": f"csb {hostname}", "hostname": hostname})

    async def get_aud_and_team(self, hostname: str) -> tuple[str, str]:
        acct = await self._acct()
        app = await self._find_app(hostname)
        if app is None:
            raise CloudflareApiError("access app not found", hostname=hostname)
        org = await self._call("GET", f"/accounts/{acct}/access/organizations")
        return str(app["aud"]), str((org or {}).get("auth_domain", ""))

    async def check_policy(self, hostname: str) -> Mapping[str, Any]:
        app = await self._find_app(hostname)
        if app is None:
            return {"exists": False}
        pols = [p for p in app.get("policies") or [] if isinstance(p, dict)]
        emails = sorted(i["email"]["email"] for p in pols for i in p.get("include") or []
                        if isinstance(i, dict) and "email" in i)
        non_email = any(k for p in pols for i in p.get("include") or []
                        if isinstance(i, dict) and "email" not in i for k in i)
        return {
            "exists": True,
            "emails": emails,
            "emails_only": bool(pols) and not non_email,
            "require_mfa": any("auth_method" in r for p in pols for r in p.get("require") or []
                               if isinstance(r, dict)),
            "managed_oauth": bool((app.get("oauth_configuration") or {}).get("enabled")),
            "redirect_uri_allowed": self._oauth_ok(app, CLAUDE_REDIRECT_URI),
        }

    # -- tunnel credential rotation (H4). Not in the frozen CloudflareApi port: used via application.tunnel_admin.TunnelApi.
    async def find_tunnel(self, name: str) -> tuple[str, str]:
        """(account_id, tunnel_id) of the live tunnel called `name`; CloudflareApiError if absent/ambiguous."""
        acct = await self._acct()
        res = await self._call("GET", f"/accounts/{acct}/cfd_tunnel",
                               params={"name": name, "is_deleted": "false"})
        hits = [t for t in res or [] if t.get("name") == name]
        if len(hits) != 1:
            raise CloudflareApiError(f"tunnel {name!r}: expected exactly 1 match, got {len(hits)}")
        return acct, str(hits[0]["id"])

    async def rotate_tunnel_secret(self, tunnel_id: str, secret_b64: str) -> None:
        """PATCH tunnel_secret (new connector password). Dry-run default: recorded in `planned`, not sent."""
        acct = await self._acct()
        await self._write("PATCH", f"/accounts/{acct}/cfd_tunnel/{tunnel_id}", {"tunnel_secret": secret_b64})

    async def cut_connections(self, tunnel_id: str) -> None:
        """DELETE .../connections: drop connectors still registered with the old secret."""
        acct = await self._acct()
        if self.dry_run:
            self.planned.append(f"DELETE /accounts/{acct}/cfd_tunnel/{tunnel_id}/connections")
            return
        await self._call("DELETE", f"/accounts/{acct}/cfd_tunnel/{tunnel_id}/connections")
