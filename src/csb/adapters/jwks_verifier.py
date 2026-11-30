"""AccessVerifier adapters (cloudflare_access, oidc_jwt) sharing one fail-closed JWKS core."""
from __future__ import annotations

import asyncio
import re
import time
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any

import httpx
import jwt

from csb.config.schema import ACCESS_JWT_HEADER, AuthCfg
from csb.errors import AccessDeniedError, ConfigError, InvalidTokenError
from csb.ports import AccessClaims

ALLOWED_ALGS = frozenset({"RS256", "ES256"})
MAX_TOKEN_CHARS = 8192
MIN_REFRESH_INTERVAL_S = 10.0
FETCH_TIMEOUT_S = 5.0
MAX_JWKS_BYTES = 1_000_000


def _deny(reason: str) -> InvalidTokenError:
    # generic message to callers; reason kept in details for audit only
    return InvalidTokenError("invalid token", reason=reason)


class JwksCache:
    """kid -> key. Refresh when stale (ttl) or on unknown kid, never more often than min_interval."""

    def __init__(self, url: str, client: httpx.AsyncClient, ttl_s: float,
                 monotonic: Callable[[], float] = time.monotonic,
                 min_interval_s: float = MIN_REFRESH_INTERVAL_S) -> None:
        self._url, self._client, self._ttl = url, client, ttl_s
        self._mono, self._min = monotonic, min_interval_s
        self._keys: dict[str, Any] = {}
        self._fetched_at: float | None = None
        self._last_attempt: float | None = None
        self._lock = asyncio.Lock()

    def _fresh(self) -> bool:
        return self._fetched_at is not None and self._mono() - self._fetched_at < self._ttl

    async def get(self, kid: str) -> Any:
        if self._fresh() and kid in self._keys:
            return self._keys[kid]
        async with self._lock:
            if self._fresh() and kid in self._keys:
                return self._keys[kid]
            now = self._mono()
            if self._last_attempt is not None and now - self._last_attempt < self._min:
                # rate-limited: serve only a still-fresh cached key, else deny
                if self._fresh() and kid in self._keys:
                    return self._keys[kid]
                raise _deny("jwks_refresh_rate_limited")
            self._last_attempt = now
            await self._refresh()
        key = self._keys.get(kid)
        if key is None:
            raise _deny("unknown_kid")
        return key

    async def _refresh(self) -> None:
        try:
            r = await self._client.get(self._url, timeout=FETCH_TIMEOUT_S)
            r.raise_for_status()
            if len(r.content) > MAX_JWKS_BYTES:
                raise ValueError("jwks too large")
            doc = r.json()
            keys: dict[str, Any] = {}
            for jwk in doc["keys"]:
                try:
                    if jwk.get("kid") and jwk.get("kty") in ("RSA", "EC") and jwk.get("use", "sig") == "sig":
                        keys[jwk["kid"]] = jwt.PyJWK(jwk).key
                except Exception:  # noqa: BLE001, S112  # fail-closed: unusable key is skipped (never trusted); others kept
                    continue
            if not keys:
                raise ValueError("no usable keys")
        except Exception as exc:  # fail closed; drop stale keys only once expired (see _fresh)
            raise _deny("jwks_unavailable") from exc
        self._keys, self._fetched_at = keys, self._mono()


class _JwksVerifier:
    provider = ""

    def __init__(self, *, issuer: str, jwks_url: str, cfg: AuthCfg, client: httpx.AsyncClient,
                 monotonic: Callable[[], float] = time.monotonic,
                 min_refresh_interval_s: float = MIN_REFRESH_INTERVAL_S) -> None:
        algs = set(cfg.algorithms)
        if not algs or not algs <= ALLOWED_ALGS:
            raise ConfigError("algorithms must be a subset of RS256/ES256")
        self._algs = frozenset(algs)
        self._issuer, self._aud, self._cfg = issuer, cfg.audience, cfg
        self._allowed = frozenset(e.casefold() for e in cfg.allowed_emails)
        self._cache = JwksCache(jwks_url, client, cfg.jwks_cache_ttl_s, monotonic, min_refresh_interval_s)

    async def verify(self, token: str) -> AccessClaims:
        if not token or len(token) > MAX_TOKEN_CHARS:
            raise _deny("malformed")
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as exc:
            raise _deny("malformed") from exc
        alg, kid = header.get("alg"), header.get("kid")
        if alg not in self._algs:  # rejects none, HS*, anything not pinned
            raise _deny("alg_not_allowed")
        if not isinstance(kid, str) or not kid:
            raise _deny("missing_kid")
        key = await self._cache.get(kid)
        try:
            payload = jwt.decode(
                token, key, algorithms=[alg], audience=self._aud, issuer=self._issuer,
                leeway=min(self._cfg.leeway_s, 30),
                options={"require": ["exp", "iss", "aud"], "verify_signature": True,
                         "verify_exp": True, "verify_nbf": True, "verify_aud": True, "verify_iss": True},
            )
        except jwt.PyJWTError as exc:
            raise _deny(type(exc).__name__) from exc
        return self._claims(payload)

    def _claims(self, p: Mapping[str, Any]) -> AccessClaims:
        ident = p.get(self._cfg.identity_claim)
        if not isinstance(ident, str) or ident.casefold() not in self._allowed:
            raise AccessDeniedError("identity not allowed")
        for k, v in self._cfg.extra_required_claims.items():
            if p.get(k) != v:
                raise AccessDeniedError("required claim mismatch")
        if self._cfg.require_mfa_claim:
            amr = p.get("amr")
            if not isinstance(amr, list) or "mfa" not in amr:
                raise AccessDeniedError("mfa required")
        aud = p["aud"]
        auds = (aud,) if isinstance(aud, str) else tuple(str(a) for a in aud)
        return AccessClaims(
            email=ident, subject=str(p.get("sub", "")), audience=auds, issuer=str(p["iss"]),
            expires_at=datetime.fromtimestamp(int(p["exp"]), tz=UTC),
        )


class CloudflareAccessVerifier(_JwksVerifier):
    provider = "cloudflare_access"

    def __init__(self, cfg: AuthCfg, client: httpx.AsyncClient, **kw: Any) -> None:
        validate_config(cfg)
        host = _team_host(cfg.team_domain or "")
        super().__init__(issuer=f"https://{host}", jwks_url=f"https://{host}/cdn-cgi/access/certs",
                         cfg=cfg, client=client, **kw)


class OidcJwtVerifier(_JwksVerifier):
    provider = "oidc_jwt"

    def __init__(self, cfg: AuthCfg, client: httpx.AsyncClient, **kw: Any) -> None:
        validate_config(cfg)
        assert cfg.issuer and cfg.jwks_url
        super().__init__(issuer=cfg.issuer, jwks_url=cfg.jwks_url, cfg=cfg, client=client, **kw)


def _team_host(team: str) -> str:
    return team.removeprefix("https://").rstrip("/")


_PLACEHOLDER_RE = re.compile(r"todo|placeholder|changeme|example|<|>|xxx", re.IGNORECASE)
_TEAM_RE = re.compile(r"^[a-z0-9-]+\.cloudflareaccess\.com$")


def validate_config(cfg: AuthCfg) -> None:
    """Provider-specific required fields (hook for `csb config validate`)."""
    if cfg.provider == "cloudflare_access":
        if not cfg.team_domain:
            raise ConfigError("auth.team_domain required for cloudflare_access")
        if "/" in _team_host(cfg.team_domain):
            raise ConfigError("auth.team_domain must be a bare host")
        if _PLACEHOLDER_RE.search(cfg.team_domain) or not _TEAM_RE.match(_team_host(cfg.team_domain)):
            raise ConfigError("auth.team_domain must be <team>.cloudflareaccess.com (placeholder/unset not allowed)")
        if not cfg.audience.strip() or _PLACEHOLDER_RE.search(cfg.audience):
            raise ConfigError("auth.audience is empty or a placeholder")
    else:
        if not cfg.issuer or not cfg.jwks_url:
            raise ConfigError("auth.issuer and auth.jwks_url required for oidc_jwt")
        if not cfg.jwks_url.startswith("https://") and not cfg.jwks_url.startswith("http://127.0.0.1"):
            raise ConfigError("auth.jwks_url must be https")


def build_verifier(cfg: AuthCfg, client: httpx.AsyncClient | None = None, **kw: Any) -> Any:
    client = client or httpx.AsyncClient(follow_redirects=False)
    cls = {"cloudflare_access": CloudflareAccessVerifier, "oidc_jwt": OidcJwtVerifier}[cfg.provider]
    return cls(cfg, client, **kw)


def token_extractor(cfg: AuthCfg) -> Callable[[Mapping[str, str]], str | None]:
    """headers (lower-cased keys) -> raw JWT or None."""
    if cfg.provider == "cloudflare_access":
        name = cfg.jwt_header.lower()
        return lambda h: h.get(name) or None
    custom = cfg.jwt_header.lower() if cfg.jwt_header != ACCESS_JWT_HEADER else None

    def extract(h: Mapping[str, str]) -> str | None:
        auth = h.get("authorization", "")
        scheme, _, tok = auth.partition(" ")
        if scheme.lower() == "bearer" and tok.strip():
            return tok.strip()
        return (h.get(custom) or None) if custom else None

    return extract
