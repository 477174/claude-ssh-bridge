from __future__ import annotations

from tests.unit.cli.conftest import Cli, FakeRuntime
from tests.unit.cli.oauth_fake import SECRET, wire

NI = ["init", "--non-interactive", "--hostname", "csb.example.com", "--tunnel-provider", "none"]


def fresh(tmp_path):
    rt = FakeRuntime(tmp_path, with_config=False)
    return Cli(rt), wire(rt)


def test_non_interactive_defaults_builtin_defers_totp(tmp_path):
    c, oa = fresh(tmp_path)
    code, out = c.js(*NI)
    cfg = c.svc.store_obj.load()
    assert code == 0 and cfg.auth.provider == "builtin" and not oa.enrolled and out["data"]["totp_confirmed"] is False


def test_interactive_builtin_enrols_and_confirms(tmp_path):
    c, oa = fresh(tmp_path)
    r = c("init", input="builtin\nnone\ncsb.example.com\n8765\nn\n123456\n")
    assert r.exit_code == 0, r.output
    assert oa.confirmed and SECRET in r.stdout and "https://csb.example.com/mcp" in r.stdout


def test_no_totp_flag(tmp_path):
    c, oa = fresh(tmp_path)
    r = c("init", "--auth-provider", "builtin", "--tunnel-provider", "none", "--hostname", "csb.example.com", "--port", "8765",
          "--no-totp", "--no-service-user")
    assert r.exit_code == 0 and not oa.enrolled and "csb auth totp enroll" in r.stdout


def test_oidc_still_selectable(tmp_path):
    c, oa = fresh(tmp_path)
    code, _ = c.js(*NI, "--auth-provider", "oidc_jwt", "--issuer", "https://i/", "--jwks-url", "https://i/j", "--audience", "a", "--email", "m@e.com")
    assert code == 0 and c.svc.store_obj.load().auth.provider == "oidc_jwt" and not oa.enrolled
