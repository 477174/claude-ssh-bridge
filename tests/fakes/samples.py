"""Sample placeholder data (RFC 5737 / example.com only)."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta

from csb.config.schema import AliasCfg, AuthCfg, Config, ExecutorCfg, TunnelCfg

T0 = datetime(2030, 1, 1, tzinfo=UTC)
AUDIENCE = "test-aud"
ISSUER = "https://idp.example.com/"
EMAIL = "me@example.com"
# HOST_KEY/HOST_FP: legacy samples, kept only for WP-D config tests (aliases no longer carry host keys)
HOST_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"  # valid-format sample key (placeholder)
HOST_FP = "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"  # sha256 fingerprint of HOST_KEY


def sample_config(**over: object) -> Config:
    base: dict[str, object] = {
        "auth": AuthCfg(provider="oidc_jwt", allowed_emails=(EMAIL,), audience=AUDIENCE, issuer=ISSUER,
                     jwks_url="https://idp.example.com/.well-known/jwks.json"),
        "tunnel": TunnelCfg(provider="none", hostname="csb.example.com"),
        "aliases": {"web-1": AliasCfg(), "prod-db": AliasCfg()},
        "executor": ExecutorCfg(owner="alice"),
    }
    base.update(over)
    return Config(**base)  # type: ignore[arg-type]


def later(seconds: float, now: datetime = T0) -> datetime:
    return now + timedelta(seconds=seconds)
