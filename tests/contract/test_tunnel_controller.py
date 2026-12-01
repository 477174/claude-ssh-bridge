"""CloudflaredController contract bits (WP-D): version via runner, status; credential never leaves the configured path."""
from __future__ import annotations

from csb.adapters.cloudflared import CloudflaredController, shred
from csb.ports import TunnelController


async def test_status_reports_version_and_satisfies_port(tmp_path):
    async def runner(argv):
        return 0, "cloudflared version 2026.11.2 (built x)", ""

    c = CloudflaredController(bin="cf", tunnel_name="t", credentials_file=None, state_dir=tmp_path,
                              render=lambda e: "", runner=runner)
    assert isinstance(c, TunnelController)
    assert (await c.status()).cloudflared_version == "2026.11.2"


def test_shred_overwrites_then_unlinks(tmp_path):
    p = tmp_path / "c.json"
    p.write_bytes(b"secret")
    assert shred(p) and not p.exists() and not shred(p)


async def test_legacy_file_is_not_deleted_on_stop(tmp_path):
    cred = tmp_path / "user-cred.json"
    cred.write_text("{}")
    c = CloudflaredController(bin="cf", tunnel_name="t", credentials_file=cred, state_dir=tmp_path, render=lambda e: "")
    await c.stop()
    assert cred.exists()  # without credential_source csb never deletes a user-managed file (only panic does)
