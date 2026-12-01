from csb.config import drift
from tests.unit.config.conftest import make_cfg


def test_apply_then_clean_then_drift(tmp_path):
    cfg = make_cfg()
    assert drift.detect_drift(cfg, tmp_path) == [str(tmp_path / "cloudflared.yml")]  # the only derived artefact
    drift.apply(cfg, tmp_path, dry_run=True)
    assert not (tmp_path / "cloudflared.yml").exists()
    drift.apply(cfg, tmp_path)
    assert drift.detect_drift(cfg, tmp_path) == []
    (tmp_path / "cloudflared.yml").write_text("tampered")
    assert drift.detect_drift(cfg, tmp_path) == [str(tmp_path / "cloudflared.yml")]


def test_no_ssh_config_or_known_hosts_artefacts(tmp_path):
    assert set(drift.expected_artefacts(make_cfg(), tmp_path)) == {tmp_path / "cloudflared.yml"}


def test_credentials_file_is_state_relative(tmp_path):
    text = drift.expected_artefacts(make_cfg(), tmp_path)[tmp_path / "cloudflared.yml"]
    assert f'credentials-file: "{tmp_path / "tunnel-credentials.json"}"' in text


def test_disabled_variant_expected_when_off(tmp_path):
    cfg = make_cfg()
    drift.apply(cfg, tmp_path, ingress_enabled=False)
    assert drift.detect_drift(cfg, tmp_path, ingress_enabled=False) == []
    assert drift.detect_drift(cfg, tmp_path, ingress_enabled=True) == [str(tmp_path / "cloudflared.yml")]
