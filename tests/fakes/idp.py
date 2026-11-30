"""Local RSA issuer + JWKS HTTP server for verifier tests (placeholders only)."""
from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm


class FakeIdp:
    def __init__(self, kid: str = "k1") -> None:
        self.kid = kid
        self._key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.public_key = self._key.public_key()
        self.other = rsa.generate_private_key(public_exponent=65537, key_size=2048)  # for forged tokens
        self.up = True

    def jwks(self) -> dict:
        jwk = json.loads(RSAAlgorithm.to_jwk(self.public_key))
        jwk.update(kid=self.kid, use="sig", alg="RS256")
        return {"keys": [jwk]}

    def mint(self, *, email: str = "me@example.com", aud: str = "test-aud", iss: str = "https://idp.example.com/",
             ttl: int = 300, forge: bool = False, alg: str = "RS256", extra: dict | None = None) -> str:
        now = int(time.time())
        claims = {"email": email, "sub": email, "aud": aud, "iss": iss, "iat": now, "nbf": now - 1,
                  "exp": now + ttl, **(extra or {})}
        if alg == "none":
            return jwt.encode(claims, key=None, algorithm="none", headers={"kid": self.kid})
        key = self.other if forge else self._key
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
        return jwt.encode(claims, pem, algorithm=alg, headers={"kid": self.kid})

    def serve(self) -> "JwksServer":
        return JwksServer(self)


class JwksServer:
    def __init__(self, idp: FakeIdp) -> None:
        outer = idp

        class H(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                if not outer.up:
                    self.send_response(503); self.end_headers(); return
                body = json.dumps(outer.jwks()).encode()
                self.send_response(200); self.send_header("Content-Type", "application/json")
                self.end_headers(); self.wfile.write(body)

            def log_message(self, *a: object) -> None:
                pass

        self.httpd = HTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.httpd.server_port}/.well-known/jwks.json"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.httpd.shutdown(); self.httpd.server_close()
