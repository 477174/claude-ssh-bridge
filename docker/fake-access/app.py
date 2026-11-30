"""Fake OIDC / Access JWT issuer for e2e. GET /jwks.json ; GET /token?email=&aud=&iss=&ttl=&forge=1&alg=none.
Placeholders only. Never use outside tests."""
import json
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

KID = "e2e-key"
ISS = "http://fake-access:8080/"
GOOD = rsa.generate_private_key(public_exponent=65537, key_size=2048)
EVIL = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def pem(k):
    return k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


class H(BaseHTTPRequestHandler):
    def _send(self, code, body, ctype="application/json"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):  # noqa: N802
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        if u.path == "/jwks.json":
            jwk = json.loads(RSAAlgorithm.to_jwk(GOOD.public_key()))
            jwk.update(kid=KID, use="sig", alg="RS256")
            return self._send(200, json.dumps({"keys": [jwk]}))
        if u.path == "/health":
            return self._send(200, "ok", "text/plain")
        if u.path == "/token":
            now = int(time.time())
            claims = {"email": q.get("email", "me@example.com"), "sub": q.get("email", "me@example.com"),
                      "aud": q.get("aud", "csb-e2e-aud"), "iss": q.get("iss", ISS), "iat": now, "nbf": now - 1,
                      "exp": now + int(q.get("ttl", "300"))}
            if q.get("alg") == "none":
                tok = jwt.encode(claims, key=None, algorithm="none", headers={"kid": KID})
            else:
                tok = jwt.encode(claims, pem(EVIL if q.get("forge") else GOOD), algorithm="RS256", headers={"kid": KID})
            return self._send(200, tok, "text/plain")
        self._send(404, "not found", "text/plain")

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 8080), H).serve_forever()
