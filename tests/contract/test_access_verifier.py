"""AccessVerifier contract matrix, run per provider against locally minted JWKS."""
from __future__ import annotations

import httpx
import jwt
import pytest

from csb.adapters.jwks_verifier import build_verifier, token_extractor, validate_config
from csb.errors import AccessDeniedError, ConfigError, InvalidTokenError
from csb.ports import AccessVerifier
from tests.integration.test_mcp_support import (
    AUD,
    EMAIL,
    ISS,
    TEAM,
    Keys,
    auth_cfg,
    jwks_doc,
    mock_client,
)

PROVIDERS = ["oidc_jwt", "cloudflare_access"]


def iss_for(provider: str) -> str:
    return ISS if provider == "oidc_jwt" else f"https://{TEAM}"


def make(provider: str, keys: Keys, calls=None, **kw):
    v = build_verifier(auth_cfg(provider, **kw.pop("cfg", {})), mock_client(lambda: jwks_doc(keys), calls), **kw)
    return v


@pytest.mark.parametrize("provider", PROVIDERS)
@pytest.mark.parametrize("kind", ["rsa", "ec"])
async def test_valid_token_accepted(provider, kind):
    keys = Keys(kind=kind)
    v = build_verifier(auth_cfg(provider, algorithms=(keys.alg,)), mock_client(lambda: jwks_doc(keys)))
    assert isinstance(v, AccessVerifier) and v.provider == provider
    c = await v.verify(keys.mint(iss=iss_for(provider)))
    assert c.email == EMAIL and c.issuer == iss_for(provider) and c.audience == (AUD,)


@pytest.mark.parametrize("provider", PROVIDERS)
@pytest.mark.parametrize("case", ["expired", "nbf_future", "wrong_aud", "wrong_iss", "no_exp", "garbage", "empty"])
async def test_invalid_tokens_rejected(provider, case):
    keys = Keys()
    v = make(provider, keys)
    iss = iss_for(provider)
    tok = {
        "expired": lambda: keys.mint(iss=iss, exp_in=-120),
        "nbf_future": lambda: keys.mint(iss=iss, nbf_in=120),
        "wrong_aud": lambda: keys.mint(iss=iss, aud="other"),
        "wrong_iss": lambda: keys.mint(iss="https://evil.example.com"),
        "no_exp": lambda: jwt.encode({"iss": iss, "aud": AUD, "email": EMAIL}, keys.private,
                                     algorithm="RS256", headers={"kid": keys.kid}),
        "garbage": lambda: "not.a.jwt",
        "empty": lambda: "",
    }[case]()
    with pytest.raises(InvalidTokenError):
        await v.verify(tok)


@pytest.mark.parametrize("provider", PROVIDERS)
async def test_leeway_tolerates_small_skew(provider):
    keys = Keys()
    v = make(provider, keys)
    assert await v.verify(keys.mint(iss=iss_for(provider), exp_in=-10))


@pytest.mark.parametrize("provider", PROVIDERS)
async def test_forged_signature_and_foreign_kid(provider):
    keys, other = Keys(), Keys()  # same kid, different key
    v = make(provider, keys)
    with pytest.raises(InvalidTokenError):
        await v.verify(other.mint(iss=iss_for(provider)))


@pytest.mark.parametrize("provider", PROVIDERS)
async def test_alg_none_and_hs256_confusion(provider):
    keys = Keys()
    v = make(provider, keys)
    iss = iss_for(provider)
    none_tok = jwt.encode({"iss": iss, "aud": AUD, "email": EMAIL, "exp": 9999999999}, None,
                          algorithm="none", headers={"kid": keys.kid})
    pub_pem = keys.private.public_key().public_bytes(
        __import__("cryptography.hazmat.primitives.serialization", fromlist=["x"]).Encoding.PEM,
        __import__("cryptography.hazmat.primitives.serialization", fromlist=["x"]).PublicFormat.SubjectPublicKeyInfo)
    # forge HS256 by hand (PyJWT refuses PEM secrets); header+payload signed with the public key as HMAC secret
    import base64
    import hashlib
    import hmac
    import json

    def b64(b: bytes) -> str:
        return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
    h = b64(json.dumps({"alg": "HS256", "kid": keys.kid, "typ": "JWT"}).encode())
    p = b64(json.dumps({"iss": iss, "aud": AUD, "email": EMAIL, "exp": 9999999999}).encode())
    sig = b64(hmac.new(pub_pem, f"{h}.{p}".encode(), hashlib.sha256).digest())
    for tok in (none_tok, f"{h}.{p}.{sig}"):
        with pytest.raises(InvalidTokenError):
            await v.verify(tok)


@pytest.mark.parametrize("provider", PROVIDERS)
async def test_email_allowlist_case_insensitive_exact(provider):
    keys = Keys()
    v = make(provider, keys)
    iss = iss_for(provider)
    assert await v.verify(keys.mint(iss=iss, email="ME@EXAMPLE.COM"))
    for bad in ("other@example.com", "me@example.com.evil.net", "xme@example.com"):
        with pytest.raises(AccessDeniedError):
            await v.verify(keys.mint(iss=iss, email=bad))
    with pytest.raises(AccessDeniedError):
        await v.verify(keys.mint(iss=iss, email=None))


async def test_mfa_and_extra_claims():
    keys = Keys()
    v = build_verifier(auth_cfg(require_mfa_claim=True, extra_required_claims={"hd": "example.com"}),
                       mock_client(lambda: jwks_doc(keys)))
    assert await v.verify(keys.mint(extra={"amr": ["pwd", "mfa"], "hd": "example.com"}))
    for extra in ({"hd": "example.com"}, {"amr": ["mfa"]}, {"amr": ["mfa"], "hd": "x.example.com"}):
        with pytest.raises(AccessDeniedError):
            await v.verify(keys.mint(extra=extra))


async def test_oidc_custom_identity_claim():
    keys = Keys()
    v = build_verifier(auth_cfg(identity_claim="upn"), mock_client(lambda: jwks_doc(keys)))
    assert (await v.verify(keys.mint(email=None, extra={"upn": "me@example.com"}))).email == "me@example.com"


# ---- JWKS behaviour
async def test_jwks_unreachable_fail_closed():
    keys = Keys()
    v = build_verifier(auth_cfg(), mock_client(lambda: httpx.Response(503)))
    with pytest.raises(InvalidTokenError):
        await v.verify(keys.mint())


async def test_jwks_transport_error_and_garbage_fail_closed():
    keys = Keys()

    def boom():
        raise httpx.ConnectError("down")
    for fn in (boom, lambda: httpx.Response(200, text="<html>"), lambda: {"keys": []}):
        v = build_verifier(auth_cfg(), mock_client(fn))
        with pytest.raises(InvalidTokenError):
            await v.verify(keys.mint())


async def test_jwks_cached_between_requests():
    keys, calls = Keys(), []
    v = make("oidc_jwt", keys, calls)
    for _ in range(3):
        await v.verify(keys.mint())
    assert len(calls) == 1


async def test_jwks_refresh_on_unknown_kid_rotation():
    old, new = Keys("old"), Keys("new")
    state = {"doc": jwks_doc(old)}
    calls: list[str] = []
    clock = {"t": 0.0}
    v = build_verifier(auth_cfg(), mock_client(lambda: state["doc"], calls),
                       monotonic=lambda: clock["t"])
    await v.verify(old.mint())
    state["doc"] = jwks_doc(old, new)
    clock["t"] += 11  # past min refresh interval
    assert await v.verify(new.mint())
    assert len(calls) == 2


async def test_jwks_refresh_rate_limited_for_unknown_kid():
    keys, calls = Keys(), []
    clock = {"t": 0.0}
    v = build_verifier(auth_cfg(), mock_client(lambda: jwks_doc(keys), calls), monotonic=lambda: clock["t"])
    await v.verify(keys.mint())
    attacker = Keys("zzz")
    for _ in range(20):
        with pytest.raises(InvalidTokenError):
            await v.verify(attacker.mint())
    assert len(calls) == 1  # all unknown-kid attempts within interval did not refetch
    clock["t"] += 11
    with pytest.raises(InvalidTokenError):
        await v.verify(attacker.mint())
    assert len(calls) == 2


async def test_jwks_stale_and_outage_denies():
    keys = Keys()
    state = {"down": False}
    clock = {"t": 0.0}

    def doc():
        return httpx.Response(503) if state["down"] else jwks_doc(keys)
    v = build_verifier(auth_cfg(jwks_cache_ttl_s=60), mock_client(doc), monotonic=lambda: clock["t"])
    await v.verify(keys.mint())
    state["down"] = True
    clock["t"] += 100  # cache expired, refresh fails => deny
    with pytest.raises(InvalidTokenError):
        await v.verify(keys.mint())


async def test_token_without_kid_rejected():
    keys = Keys()
    with pytest.raises(InvalidTokenError):
        await make("oidc_jwt", keys).verify(keys.mint(kid=None))


# ---- config / extraction
def test_validate_config_hooks():
    with pytest.raises(ConfigError):
        validate_config(auth_cfg("cloudflare_access", team_domain=None))
    with pytest.raises(ConfigError):
        validate_config(auth_cfg("oidc_jwt", issuer=None))
    with pytest.raises(ConfigError):
        validate_config(auth_cfg("oidc_jwt", jwks_url="http://idp.example.com/jwks"))
    validate_config(auth_cfg("oidc_jwt"))
    validate_config(auth_cfg("cloudflare_access"))


def test_token_extractors():
    cf = token_extractor(auth_cfg("cloudflare_access"))
    assert cf({"cf-access-jwt-assertion": "t"}) == "t" and cf({"authorization": "Bearer t"}) is None
    oidc = token_extractor(auth_cfg("oidc_jwt"))
    assert oidc({"authorization": "Bearer abc"}) == "abc"
    assert oidc({"authorization": "Basic abc"}) is None and oidc({"cf-access-jwt-assertion": "t"}) is None
    assert oidc({}) is None
