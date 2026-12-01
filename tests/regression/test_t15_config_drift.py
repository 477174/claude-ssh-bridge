import pytest

from csb.config import drift
from csb.errors import ConfigDriftError
from tests.unit.config.conftest import make_cfg


def test_t15_config_drift_detected(tmp_path):
    cfg = make_cfg()
    drift.apply(cfg, tmp_path)
    drift.check_drift(cfg, tmp_path)  # clean
    (tmp_path / "cloudflared.yml").write_text((tmp_path / "cloudflared.yml").read_text() + "  - hostname: evil\n")
    with pytest.raises(ConfigDriftError) as ei:
        drift.check_drift(cfg, tmp_path)
    assert str(tmp_path / "cloudflared.yml") in ei.value.details["artefacts"]


def test_t15_config_change_without_apply_is_drift(tmp_path):
    drift.apply(make_cfg(), tmp_path)
    changed = make_cfg(tunnel=make_cfg().tunnel.model_copy(update={"name": "other"}))
    assert drift.detect_drift(changed, tmp_path)
