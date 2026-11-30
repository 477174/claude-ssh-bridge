"""Install-gap regressions: root useradd w/o sudo, placeholder auth rejection, doctor jwks/org proof."""
from __future__ import annotations

import asyncio
from types import SimpleNamespace

import httpx
import pytest

from csb.adapters.jwks_verifier import validate_config
from csb.adapters.service_user import create_argv
from csb.cli.runtime import jwks_status
from csb.config.schema import AuthCfg
from csb.errors import ConfigError


def test_root_uses_useradd_directly():
    assert create_argv("csb", "linux", uid=0)[0] == "useradd"
    assert create_argv("csb", "linux", uid=1000)[:3] == ["sudo", "-n", "useradd"]
    assert create_argv("csb", "darwin", uid=0)[0] == "sysadminctl"


def _auth(**kw):
    base = {"provider": "cloudflare_access", "audience": "a1b2c3d4e5f6", "team_domain": "myteam.cloudflareaccess.com", "allowed_emails": ("a@b.co",)}
    return AuthCfg(**{**base, **kw})


def test_good_auth_ok():
    validate_config(_auth())


@pytest.mark.parametrize("kw", [
    {"audience": ""}, {"audience": "TODO-AUD"}, {"audience": "<placeholder>"}, {"audience": "changeme"},
    {"team_domain": "TODO.cloudflareaccess.com"}, {"team_domain": "evil.example.com"},
    {"team_domain": "x.cloudflareaccess.com/p"}, {"team_domain": "My_Team.cloudflareaccess.com"},
])
def test_placeholder_auth_rejected(kw):
    with pytest.raises((ConfigError, ValueError)):  # empty audience is already rejected by AuthCfg (pydantic ValueError)
        validate_config(_auth(**kw))


def _V(cfg):
    validate_config(cfg.auth)


def _cfg(td):
    return SimpleNamespace(auth=_auth(team_domain=td))


def _client(certs, ident):
    def h(r: httpx.Request) -> httpx.Response:
        return certs if r.url.path.endswith("/certs") else ident
    return httpx.AsyncClient(transport=httpx.MockTransport(h))


def _run(certs, ident):
    return asyncio.run(jwks_status(_cfg("myteam.cloudflareaccess.com"), _V, client=_client(certs, ident)))


def test_jwks_ok():
    assert _run(httpx.Response(200, json={"keys": [{"kid": "k"}]}), httpx.Response(400, json={"err": "no app token set"})) == "ok"


def test_jwks_empty_keys_fails():
    assert _run(httpx.Response(200, json={"keys": []}), httpx.Response(400, json={"err": "x"})) != "ok"


def test_identity_not_access_shaped_fails():
    assert _run(httpx.Response(200, json={"keys": [{}]}), httpx.Response(200, text="<html>")) != "ok"


def test_placeholder_fails_without_network():
    assert asyncio.run(jwks_status(_cfg("TODO.cloudflareaccess.com"), _V)) != "ok"
