from csb.config import drift


def test_apply_then_clean_then_drift(tmp_path, cfg):
    assert len(drift.detect_drift(cfg, tmp_path)) == 2  # missing
    drift.apply(cfg, tmp_path, dry_run=True)
    assert not (tmp_path / "cloudflared.yml").exists()
    drift.apply(cfg, tmp_path)
    assert drift.detect_drift(cfg, tmp_path) == []
    (tmp_path / "ssh" / "config").write_text("tampered")
    assert drift.detect_drift(cfg, tmp_path) == [str(tmp_path / "ssh" / "config")]


def test_disabled_variant_expected_when_off(tmp_path, cfg):
    drift.apply(cfg, tmp_path, ingress_enabled=False)
    assert drift.detect_drift(cfg, tmp_path, ingress_enabled=False) == []
    assert drift.detect_drift(cfg, tmp_path, ingress_enabled=True) == [str(tmp_path / "cloudflared.yml")]
