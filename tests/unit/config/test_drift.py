from csb.config import drift
from csb.config.schema import SshCfg
from tests.unit.config.conftest import make_cfg


def _cfg(tmp_path):
    return make_cfg(ssh=SshCfg(known_hosts_path=str(tmp_path / "ssh" / "known_hosts")))


def test_apply_then_clean_then_drift(tmp_path):
    cfg = _cfg(tmp_path)
    assert len(drift.detect_drift(cfg, tmp_path)) == 3  # missing
    drift.apply(cfg, tmp_path, dry_run=True)
    assert not (tmp_path / "cloudflared.yml").exists()
    drift.apply(cfg, tmp_path)
    assert drift.detect_drift(cfg, tmp_path) == []
    (tmp_path / "ssh" / "config").write_text("tampered")
    assert drift.detect_drift(cfg, tmp_path) == [str(tmp_path / "ssh" / "config")]


def test_disabled_variant_expected_when_off(tmp_path):
    cfg = _cfg(tmp_path)
    drift.apply(cfg, tmp_path, ingress_enabled=False)
    assert drift.detect_drift(cfg, tmp_path, ingress_enabled=False) == []
    assert drift.detect_drift(cfg, tmp_path, ingress_enabled=True) == [str(tmp_path / "cloudflared.yml")]


def test_known_hosts_is_drift_checked(tmp_path):
    cfg = _cfg(tmp_path)
    drift.apply(cfg, tmp_path)
    kh = tmp_path / "ssh" / "known_hosts"
    assert "ssh-ed25519" in kh.read_text()
    kh.write_text("evil ssh-ed25519 AAAA\n")
    assert drift.detect_drift(cfg, tmp_path) == [str(kh)]
