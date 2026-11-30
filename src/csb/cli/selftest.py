"""JWT self-test: mint a token with a locally generated key + JWKS and verify it the way the server would.
Proves the crypto stack and the configured algorithm/claims work, and that tampering/wrong audience is rejected."""
from __future__ import annotations

import json
import time
from typing import Any

import jwt
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from csb.config.schema import Config
from csb.errors import CsbError

KID = "selftest"


class SelfTestError(CsbError):
    code = "jwt_selftest_failed"
    exit_code = 60


def _key(alg: str) -> Any:
    return ec.generate_private_key(ec.SECP256R1()) if alg == "ES256" else rsa.generate_private_key(65537, 2048)


async def jwt_selftest(cfg: Config) -> str:
    a = cfg.auth
    alg = a.algorithms[0]
    key = _key(alg)
    jwk = json.loads(jwt.algorithms.get_default_algorithms()[alg].to_jwk(key.public_key()))
    jwks = jwt.PyJWKSet.from_dict({"keys": [{**jwk, "kid": KID, "use": "sig", "alg": alg}]})
    now = int(time.time())
    iss = a.issuer or (f"https://{a.team_domain}" if a.team_domain else "selftest")
    claims = {a.identity_claim: a.allowed_emails[0], "aud": a.audience, "iss": iss, "iat": now, "exp": now + 60}
    token = jwt.encode(claims, key, algorithm=alg, headers={"kid": KID})

    def verify(tok: str, aud: str) -> dict[str, Any]:
        signing = jwks[KID].key
        return jwt.decode(tok, signing, algorithms=[alg], audience=aud, issuer=iss, leeway=a.leeway_s)  # type: ignore[no-any-return]

    if verify(token, a.audience)[a.identity_claim] != a.allowed_emails[0]:
        raise SelfTestError("valid token verified with wrong identity")
    head, payload, sig = token.split(".")
    flipped = sig[:-4] + ("A" if sig[-4] != "A" else "B") + sig[-3:]  # 4th-from-last char: always changes signature bytes
    for bad, label in ((f"{head}.{payload}.{flipped}", "tampered signature"), (token, "wrong audience")):
        try:
            verify(bad, a.audience if label != "wrong audience" else a.audience + "-x")
        except jwt.PyJWTError:
            continue
        raise SelfTestError(f"{label} was accepted")
    return f"{alg} mint+verify ok; tampered/wrong-audience rejected"
