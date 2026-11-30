import os

import pytest

from csb import composition as c
from csb.adapters.builtin_verifier import BuiltinAccessVerifier
from csb.config.schema import AuthCfg, BuiltinAuthCfg, TunnelCfg
from csb.errors import ConfigError, ConsentNotFoundError, SessionNotFoundError
from tests.fakes.samples import sample_config
from tests.unit.application.test_composition import write_cfg


def _cfg(tmp_path, **b):
    return write_cfg(tmp_path, auth=AuthCfg(provider="builtin", builtin=BuiltinAuthCfg(
        store_path=str(tmp_path / "oauth.db"), totp_secret_file=str(tmp_path / "totp.secret"), **b)))


def test_validator_needs_no_access_fields():
    cfg = sample_config(auth=AuthCfg(provider="builtin"))
    c.validate_providers(cfg)
    assert cfg.auth.audience == "" and cfg.auth.team_domain is None


def test_validator_rejects_placeholder_host():
    with pytest.raises(ConfigError):
        c.validate_builtin(sample_config(auth=AuthCfg(provider="builtin"), tunnel=TunnelCfg(provider="none", hostname="<host>")))


def test_builtin_registry_needs_service():
    with pytest.raises(ConfigError):
        c.AUTH_PROVIDERS["builtin"](sample_config(auth=AuthCfg(provider="builtin")), None)


def test_build_wires_oauth(tmp_path):
    app = c.build(_cfg(tmp_path, revoke_grants_on_off=True), check_perms=False, state_dir=tmp_path / "state")
    assert isinstance(app.verifier, BuiltinAccessVerifier) and app.oauth is not None
    assert app.panic._oauth is app.oauth and app.bridge._oauth is app.oauth and app.bridge._revoke_on_off is True
    assert app.serve_uc._oauth_gc is not None
    paths = {r.path for r in c.build_asgi(app).router.routes}
    assert "/authorize" in paths and "/token" in paths


def test_non_builtin_has_no_oauth(tmp_path):
    app = c.build(write_cfg(tmp_path), check_perms=False, state_dir=tmp_path / "state")
    assert app.oauth is None and app.serve_uc._oauth_gc is None
    with pytest.raises(ConfigError):
        c.oauth_of(app)


async def test_ops_enrol_sessions_revoke_deny(tmp_path):
    app = c.build(_cfg(tmp_path), check_perms=False, state_dir=tmp_path / "state")
    ops = c.control_ops(app)
    assert await ops["sessions"]({}, 1) == [] and await ops["consents"]({}, 1) == []
    e = await ops["totp_enroll"]({}, 1)
    assert e["secret_b32"] and e["otpauth_uri"].startswith("otpauth://")
    assert os.stat(tmp_path / "totp.secret").st_mode & 0o777 == 0o600
    assert (await ops["totp_show_uri"]({}, 1))["secret_b32"] == e["secret_b32"]
    app.totp.mark_confirmed()
    with pytest.raises(ConfigError):
        await ops["totp_show_uri"]({}, 1)
    with pytest.raises(ConfigError):
        await ops["totp_enroll"]({}, 1)
    with pytest.raises(SessionNotFoundError):
        await ops["revoke"]({"target": "nope"}, 1)
    with pytest.raises(ConsentNotFoundError):
        await ops["consent"]({"code": "AAAA-BBBB"}, 1)
    with pytest.raises(ConsentNotFoundError):
        await ops["consent_deny"]({"code": "AAAA-BBBB"}, 1)
    assert (await ops["unlock"]({}, 1)) == {"unlocked": True}


async def test_ops_on_non_builtin_raise_config_error(tmp_path):
    app = c.build(write_cfg(tmp_path), check_perms=False, state_dir=tmp_path / "state")
    with pytest.raises(ConfigError):
        await c.control_ops(app)["sessions"]({}, 1)
