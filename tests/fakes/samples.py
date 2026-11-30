"""Sample placeholder data (RFC 5737 / example.com only)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from csb.config.schema import AliasCfg, AuthCfg, Config, TunnelCfg

T0 = datetime(2030, 1, 1, tzinfo=timezone.utc)
AUDIENCE = "test-aud"
ISSUER = "https://idp.example.com/"
EMAIL = "me@example.com"


def sample_config(**over: object) -> Config:
    base: dict[str, object] = dict(
        auth=AuthCfg(provider="oidc_jwt", allowed_emails=(EMAIL,), audience=AUDIENCE, issuer=ISSUER,
                     jwks_url="https://idp.example.com/.well-known/jwks.json"),
        tunnel=TunnelCfg(provider="none", hostname="csb.example.com"),
        aliases={
            "web-1": AliasCfg(host="web.example.com", user="deploy", host_key_fingerprint="SHA256:abc",
                              egress_cidrs=("198.51.100.7/32",)),
            "prod-db": AliasCfg(host="db.example.com", user="deploy", host_key_fingerprint="SHA256:def"),
        },
    )
    base.update(over)
    return Config(**base)  # type: ignore[arg-type]


def later(seconds: float, now: datetime = T0) -> datetime:
    return now + timedelta(seconds=seconds)
