"""Fake OIDC / Access JWT issuer for e2e. GET /jwks.json ; GET /ip ; GET /token?email=&aud=&iss=&ttl=&forge=1&alg=none.
Placeholders only. Never use outside tests."""
import datetime as dt
import json
import ssl
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import jwt
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from jwt.algorithms import RSAAlgorithm

KID = "e2e-key"
ISS = "https://fake-access:8080/"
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

    def do_GET(self):
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        if u.path == "/jwks.json":
            jwk = json.loads(RSAAlgorithm.to_jwk(GOOD.public_key()))
            jwk.update(kid=KID, use="sig", alg="RS256")
            return self._send(200, json.dumps({"keys": [jwk]}))
        if u.path in ("/ip", "/"):  # egress-check endpoint ("/" = https://api.ipify.org in the setup e2e): plain-text address the caller connects from
            return self._send(200, self.client_address[0], "text/plain")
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


def make_tls(host="fake-access", ca_out="/shared/ca.pem", d="/tmp/tls", sans=()):
    """Throwaway CA + server cert (SAN=host); CA published to the shared volume for the csb container."""
    import os
    os.makedirs(d, exist_ok=True)
    now = dt.datetime.now(dt.UTC)
    name = lambda cn: x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca = (x509.CertificateBuilder().subject_name(name("csb-e2e-ca")).issuer_name(name("csb-e2e-ca"))
          .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=1))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .sign(ca_key, hashes.SHA256()))
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    crt = (x509.CertificateBuilder().subject_name(name(host)).issuer_name(ca.subject)
           .public_key(key.public_key()).serial_number(x509.random_serial_number())
           .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=1))
           .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in dict.fromkeys([host, *sans])]), critical=False)
           .sign(ca_key, hashes.SHA256()))
    kp, cp = f"{d}/key.pem", f"{d}/cert.pem"
    Path(kp).write_bytes(pem(key))
    Path(cp).write_bytes(crt.public_bytes(serialization.Encoding.PEM))
    tmp = ca_out + ".tmp"
    Path(tmp).write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    os.chmod(tmp, 0o644)
    os.replace(tmp, ca_out)
    return cp, kp


if __name__ == "__main__":
    import os
    cp, kp = make_tls(sans=[n for n in os.environ.get("FAKE_ACCESS_SANS", "").split(",") if n])  # setup e2e: also answers as api.ipify.org on :443
    srv = HTTPServer(("0.0.0.0", int(os.environ.get("FAKE_ACCESS_PORT", "8080"))), H)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cp, kp)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.serve_forever()
