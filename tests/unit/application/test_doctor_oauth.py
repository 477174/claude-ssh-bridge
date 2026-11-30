import asyncio

from csb.application.doctor import OAuthProbe, run_doctor
from csb.config.schema import AuthCfg, BuiltinAuthCfg
from tests.fakes.samples import sample_config
from tests.unit.cli.test_doctor import _by, _env


def _probe(totp=(), store=(), meta=()):
    async def m():
        return list(meta)
    return OAuthProbe(lambda: list(totp), lambda: list(store), m)


def _run(tmp_path, probe, **auth):
    cfg = sample_config(auth=AuthCfg(provider="builtin", **auth))
    return _by(asyncio.run(run_doctor(_env(tmp_path, cfg=cfg, oauth=probe))))


def test_all_pass_and_no_access_checks(tmp_path):
    c = _run(tmp_path, _probe())
    for n in ("fields", "issuer", "redirects", "totp", "store", "metadata"):
        assert c[f"auth.builtin.{n}"].status == "PASS"
    assert "auth.jwks" not in c and "auth.jwt_selftest" not in c


def test_probe_problems_fail(tmp_path):
    c = _run(tmp_path, _probe(totp=["not enrolled"], store=["mode"], meta=["bad issuer"]))
    assert all(c[f"auth.builtin.{n}"].status == "FAIL" for n in ("totp", "store", "metadata"))


def test_empty_redirects_and_http_fail(tmp_path):
    assert _run(tmp_path, _probe(), builtin=BuiltinAuthCfg(allowed_redirect_uris=()))["auth.builtin.redirects"].status == "FAIL"
    assert _run(tmp_path, _probe(), builtin=BuiltinAuthCfg(allowed_redirect_uris=("http://x/cb",)))["auth.builtin.redirects"].status == "FAIL"


def test_warns(tmp_path):
    c = _run(tmp_path, _probe(), builtin=BuiltinAuthCfg(allow_loopback_redirects=True, max_clients=50))
    assert c["auth.builtin.loopback"].status == "WARN" and c["auth.builtin.max_clients"].status == "WARN"


def test_missing_probe_fails(tmp_path):
    assert _run(tmp_path, None)["auth.builtin.probe"].status == "FAIL"


def test_lockout_and_stale_session_warns(tmp_path):
    async def one():
        return ["login lockout active (global)"]

    async def two():
        return ["1 session(s) older than 80%"]
    p = OAuthProbe(lambda: [], lambda: [], one, lockout_problems=one, stale_session_problems=two)
    c = _run(tmp_path, p)
    assert c["auth.builtin.lockout"].status == "WARN" and c["auth.builtin.sessions"].status == "WARN"
    c = _run(tmp_path, _probe())
    assert "auth.builtin.lockout" not in c
