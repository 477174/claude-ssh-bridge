"""Redirect-URI allowlist (exact match) and RFC 8707 resource canonicalisation."""
from __future__ import annotations

from collections.abc import Collection
from urllib.parse import urlsplit

_LOOPBACK = ("127.0.0.1", "localhost")
_DEFAULT_PORT = {"https": 443, "http": 80}


def _clean(uri: str) -> bool:
    return bool(uri) and "*" not in uri and "#" not in uri and uri.isascii() and uri.isprintable() and " " not in uri


def redirect_allowed(uri: str, allowed: Collection[str], *, allow_loopback: bool) -> bool:
    if not _clean(uri):
        return False
    if uri in allowed:  # exact, case-sensitive, no normalisation
        return True
    if not allow_loopback:
        return False
    try:
        p = urlsplit(uri)
        return p.scheme == "http" and p.hostname in _LOOPBACK and p.port is not None and "@" not in p.netloc and p.netloc.startswith(p.hostname)
    except ValueError:
        return False


def normalize_resource(url: str) -> str:
    """Lower-case scheme/host, drop default port, fragment and trailing slash(es)."""
    try:
        p = urlsplit(url.strip())
        host = p.hostname or ""
        port = p.port
    except ValueError:
        return url.strip()
    netloc = host if port is None or port == _DEFAULT_PORT.get(p.scheme.lower()) else f"{host}:{port}"
    q = f"?{p.query}" if p.query else ""
    return f"{p.scheme.lower()}://{netloc}{p.path.rstrip('/')}{q}"


def resources_equal(a: str, b: str) -> bool:
    return bool(a) and bool(b) and normalize_resource(a) == normalize_resource(b)
