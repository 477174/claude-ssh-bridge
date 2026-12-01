"""H4 (WP-D): Cloudflare API rotate requests, doctor credential findings, and (Amendment 13) the tunnel credential in the service user's STATE dir."""
from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import httpx
import pytest

from csb.adapters.cf_api import CloudflareApiClient
from csb.adapters.tunnel_probe import credential_findings

CRED = json.dumps({"AccountTag": "a", "TunnelSecret": "c2VjcmV0", "TunnelID": "t1"}).encode()


# ---- panic -------------------------------------------------------------------------------------------------------
# ---- rotation ----------------------------------------------------------------------------------------------------
class FakeApi:
    def __init__(self):
        self.calls: list[tuple] = []

    async def find_tunnel(self, name):
        self.calls.append(("find", name))
        return "acct", "tid"

    async def rotate_tunnel_secret(self, tid, b64):
        self.calls.append(("rotate", tid, b64))

    async def cut_connections(self, tid):
        self.calls.append(("cut", tid))


class FakeCert:
    def __init__(self):
        self.calls: list[tuple] = []

    async def create_with_cert(self, name, cert):
        self.calls.append(("create", name))
        return "tid2", CRED

    async def route_dns_overwrite(self, name, host, cert):
        self.calls.append(("route", name, host))

    async def delete_tunnel(self, name, cert):
        self.calls.append(("delete", name))


async def test_h4_cf_api_rotate_requests():
    seen: list[tuple[str, str, object]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content) if req.content else None
        seen.append((req.method, req.url.path.removeprefix("/client/v4"), body))
        res = [{"id": "tid", "name": "csbtun"}] if req.method == "GET" else {}
        return httpx.Response(200, json={"success": True, "errors": [], "result": res})

    api = CloudflareApiClient("tok", "acct", dry_run=False,
                              client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    assert await api.find_tunnel("csbtun") == ("acct", "tid")
    await api.rotate_tunnel_secret("tid", "QUJD")
    await api.cut_connections("tid")
    assert seen[1:] == [("PATCH", "/accounts/acct/cfd_tunnel/tid", {"tunnel_secret": "QUJD"}),
                        ("DELETE", "/accounts/acct/cfd_tunnel/tid/connections", None)]


async def test_h4_cf_api_dry_run_sends_nothing():
    sent: list[str] = []
    api = CloudflareApiClient("tok", "acct", client=httpx.AsyncClient(transport=httpx.MockTransport(
        lambda r: (sent.append(r.method), httpx.Response(200, json={"success": True, "result": {}}))[1])))
    await api.rotate_tunnel_secret("tid", "QUJD")
    await api.cut_connections("tid")
    assert sent == [] and len(api.planned) == 2


# ---- doctor ------------------------------------------------------------------------------------------------------
def test_h4_doctor_extra_copies_and_cert(tmp_path):
    own = tmp_path / "run" / "cred.json"
    own.parent.mkdir()
    own.write_bytes(CRED)
    own.chmod(0o600)
    d = tmp_path / "home" / ".cloudflared"
    d.mkdir(parents=True)
    (d / "t1.json").write_bytes(CRED)
    (d / "cert.pem").write_text("pem")
    (d / "other.json").write_text("{}")  # not a credential
    f = credential_findings(credentials_file=own, dirs=[d, tmp_path / "absent"], running_as_root=True)
    msgs = [x.message for x in f]
    assert [x.level for x in f] == ["WARN", "WARN"] and any("cert.pem" in m for m in msgs)
    assert any("t1.json" in m for m in msgs) and not any("other.json" in m for m in msgs)
    own.chmod(0o644)
    assert credential_findings(credentials_file=own, dirs=[])[0].level == "FAIL"
    assert "TunnelSecret" not in "".join(msgs)


@pytest.mark.skipif(os.geteuid() == 0, reason="N/A: root reads everything")
def test_h4_doctor_unreadable_dir_is_skip(tmp_path):
    d = tmp_path / ".cloudflared"
    d.mkdir()
    d.chmod(0)
    try:
        assert credential_findings(credentials_file=None, dirs=[d])[0].level == "SKIP"
    finally:
        d.chmod(0o700)


# ---- H14 tmpfs lifecycle -----------------------------------------------------------------------------------------


# ---- simple model (Amendment 13): the tunnel credential lives in the SERVICE USER's state dir, never in the root-owned config dir ----
def _state_prov(tmp_path):
    import pwd
    import types

    from csb.adapters.host_provisioner import SystemHostProvisioner
    pw = pwd.getpwnam("nobody")
    import atexit
    import shutil
    import tempfile
    base = Path(tempfile.mkdtemp(prefix="csb-h4-"))  # pytest's tmp root is 0700 root: `nobody` could not enter it
    atexit.register(shutil.rmtree, base, True)
    os.chmod(base, 0o755)
    home = base / "home"
    home.mkdir()
    os.chmod(home, 0o755)
    os.chown(home, pw.pw_uid, pw.pw_gid)

    async def run(argv):
        return 0, "", ""
    p = SystemHostProvisioner(run=run, require_root=False, root_home=tmp_path / "roothome", meta=tmp_path / "m", pointer=tmp_path / "p")
    p._pw = lambda u, s: types.SimpleNamespace(pw_name=pw.pw_name, pw_uid=pw.pw_uid, pw_gid=pw.pw_gid, pw_dir=str(home))  # type: ignore[method-assign]
    return p, pw, home


@pytest.mark.skipif(os.geteuid() != 0, reason="N/A: needs root (chown)")
def test_h4_credential_goes_to_state_dir_owned_by_service_user_not_the_config_dir(tmp_path):
    p, pw, home = _state_prov(tmp_path)
    old_dir = home / ".config" / "csb"  # the OLD location: a root-owned dir inside the service user's home (real machine history)
    old_dir.mkdir(parents=True)
    src = old_dir / "tunnel-credentials.json"
    src.write_bytes(CRED)
    os.chown(old_dir, 0, 0)
    dest = p.copy_tunnel_credentials(src, "nobody")
    st = dest.stat()
    assert dest == home / ".local" / "state" / "csb" / "tunnel-credentials.json"
    assert (st.st_uid, stat.S_IMODE(st.st_mode)) == (pw.pw_uid, 0o600) and dest.parent.stat().st_uid == pw.pw_uid
    assert src.read_bytes() == CRED  # source untouched (the migration removes it later, as root)


@pytest.mark.skipif(os.geteuid() != 0, reason="N/A: needs root (chown/setuid)")
def test_h4_service_user_can_delete_its_credential_regression_permission_error(tmp_path):
    """Real failure: the service user could not unlink /home/csb/.config/csb/tunnel-credentials.json (root-owned dir): PermissionError."""
    from csb.adapters.daemon_control import run_as_user
    p, _pw, _home = _state_prov(tmp_path)
    src = tmp_path / "src.json"
    src.write_bytes(CRED)
    dest = p.copy_tunnel_credentials(src, "nobody")
    run_as_user("nobody", lambda path: __import__("pathlib").Path(path).unlink(), str(dest))  # raises CsbError on PermissionError
    assert not dest.exists()


@pytest.mark.skipif(os.geteuid() != 0, reason="N/A: needs root (chown)")
def test_h4_copy_replaces_a_root_owned_copy_and_is_idempotent(tmp_path):
    p, pw, home = _state_prov(tmp_path)
    state = home / ".local" / "state" / "csb"
    state.mkdir(parents=True)
    dest = state / "tunnel-credentials.json"
    dest.write_bytes(CRED)  # root-owned copy from the failed first run
    os.chmod(dest, 0o644)
    src = tmp_path / "src.json"
    src.write_bytes(CRED)
    p.copy_tunnel_credentials(src, "nobody")
    p.copy_tunnel_credentials(src, "nobody")
    st = dest.stat()
    assert (st.st_uid, stat.S_IMODE(st.st_mode)) == (pw.pw_uid, 0o600) and dest.read_bytes() == CRED


def test_h4_credential_refuses_root_home_and_unreadable_source(tmp_path):
    import types

    from csb.adapters.host_provisioner import SystemHostProvisioner
    from csb.errors import SetupBlockedError

    async def run(argv):
        return 0, "", ""
    p = SystemHostProvisioner(run=run, require_root=False, root_home=tmp_path / "rh")
    p._pw = lambda u, s: types.SimpleNamespace(pw_name="x", pw_uid=os.geteuid(), pw_gid=os.getegid(), pw_dir=str(tmp_path / "rh"))  # type: ignore[method-assign]
    good = tmp_path / "g.json"
    good.write_bytes(CRED)
    with pytest.raises(SetupBlockedError):
        p.copy_tunnel_credentials(good, "x")  # would land under root's HOME
    with pytest.raises(SetupBlockedError):
        p.copy_tunnel_credentials(tmp_path / "missing.json", "x")


def test_h4_unit_text_has_no_credential_bind_the_state_dir_is_writable(tmp_path):
    from csb.config.generators.service import systemd_unit
    from tests.unit.config.conftest import make_cfg
    u = systemd_unit(make_cfg(), "h", exec_path="/opt/csb/bin/csb", config_path=tmp_path / "c.toml", state_dir=tmp_path / "st")
    assert f"BindPaths={tmp_path / 'st'}" in u and "BindPaths=/run/csb" in u and "tunnel-credentials" not in u
