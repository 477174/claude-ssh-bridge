"""T2: forged/expired/wrong-app JWTs, non-allowlisted identity, JWKS outage => denied (fail closed)."""
import httpx
import pytest

from csb.adapters.jwks_verifier import build_verifier
from csb.errors import AccessDeniedError, InvalidTokenError
from tests.contract.test_access_verifier import iss_for
from tests.integration.test_mcp_support import Keys, auth_cfg, jwks_doc, mock_client

import jwt

P = ["oidc_jwt", "cloudflare_access"]


def mk(p, keys, fn=None):
    return build_verifier(auth_cfg(p), mock_client(fn or (lambda: jwks_doc(keys))))


@pytest.mark.parametrize("p", P)
async def test_t2_expired_jwt(p):
    k = Keys()
    with pytest.raises(InvalidTokenError):
        await mk(p, k).verify(k.mint(iss=iss_for(p), exp_in=-3600))


@pytest.mark.parametrize("p", P)
async def test_t2_forged_signature(p):
    k = Keys()
    with pytest.raises(InvalidTokenError):
        await mk(p, k).verify(Keys().mint(iss=iss_for(p)))
    tok = k.mint(iss=iss_for(p))
    head, pay, sig = tok.split(".")
    with pytest.raises(InvalidTokenError):
        await mk(p, k).verify(f"{head}.{pay}.{sig[:-4]}AAAA")


@pytest.mark.parametrize("p", P)
async def test_t2_wrong_audience_issuer_alg_none(p):
    k = Keys()
    v = mk(p, k)
    for tok in (k.mint(iss=iss_for(p), aud="other-app"), k.mint(iss="https://evil.example.com"),
                jwt.encode({"iss": iss_for(p), "aud": "aud-tag-1", "email": "me@example.com", "exp": 9999999999},
                           None, algorithm="none", headers={"kid": k.kid})):
        with pytest.raises(InvalidTokenError):
            await v.verify(tok)


@pytest.mark.parametrize("p", P)
async def test_t2_email_not_allowlisted(p):
    k = Keys()
    with pytest.raises(AccessDeniedError):
        await mk(p, k).verify(k.mint(iss=iss_for(p), email="attacker@example.com"))


@pytest.mark.parametrize("p", P)
async def test_t2_jwks_unreachable_fail_closed(p):
    k = Keys()
    with pytest.raises(InvalidTokenError):
        await mk(p, k, lambda: httpx.Response(500)).verify(k.mint(iss=iss_for(p)))
