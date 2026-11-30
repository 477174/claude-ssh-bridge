import pytest

from csb.domain.redirects import normalize_resource, redirect_allowed, resources_equal

OK = "https://claude.ai/api/mcp/auth_callback"
AL = (OK,)


def test_exact_match():
    assert redirect_allowed(OK, AL, allow_loopback=False)


@pytest.mark.parametrize("bad", [
    OK + "/", OK.upper(), OK.replace("https", "HTTPS"), "https://user@claude.ai/api/mcp/auth_callback", "https://claude.ai@evil.example.net/api/mcp/auth_callback",
    "//evil.example.net/x", OK + "#f", OK + "?x=1", OK + " ", " " + OK, OK + "\n", "https://claude.ai/api/mcp/auth_callback/../x", "", "https://*.claude.ai/x",
    "http://claude.ai/api/mcp/auth_callback", "https://claude.ai:443/api/mcp/auth_callback",
])
def test_rejects(bad):
    assert not redirect_allowed(bad, AL, allow_loopback=True)


def test_wildcard_and_fragment_rejected_even_if_listed():
    assert not redirect_allowed("https://x.example.com/*", ("https://x.example.com/*",), allow_loopback=False)
    assert not redirect_allowed("https://x.example.com/a#b", ("https://x.example.com/a#b",), allow_loopback=False)


@pytest.mark.parametrize("u", ["http://127.0.0.1:8080/cb", "http://localhost:3000/a/b"])
def test_loopback_flag(u):
    assert not redirect_allowed(u, AL, allow_loopback=False)
    assert redirect_allowed(u, AL, allow_loopback=True)


@pytest.mark.parametrize("u", [
    "http://127.0.0.1/cb", "https://127.0.0.1:80/cb", "http://127.0.0.1.evil.example.net:80/cb", "http://u@127.0.0.1:80/cb", "http://LOCALHOST:80/cb",
    "http://localhost:abc/cb", "http://[::1]:80/cb", "http://0.0.0.0:80/cb", "http://127.0.0.1:80/cb#x",
])
def test_loopback_rejects(u):
    assert not redirect_allowed(u, AL, allow_loopback=True)


def test_resource_normalisation():
    c = "https://h.example.com/mcp"
    for v in (c, c + "/", "HTTPS://H.Example.com/mcp", "https://h.example.com:443/mcp", c + "#frag"):
        assert normalize_resource(v) == c and resources_equal(v, c)
    for v in ("https://h.example.com/mcp2", "http://h.example.com/mcp", "https://h.example.com:8443/mcp", "https://h.example.com.evil.example.net/mcp", "https://h.example.com/", ""):
        assert not resources_equal(v, c)
    assert not resources_equal("", "")
