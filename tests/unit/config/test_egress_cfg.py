import pytest
from pydantic import ValidationError

from csb.config.schema import DEFAULT_EGRESS_CHECK_URL, AliasCfg, BridgeCfg
from tests.fakes.samples import HOST_FP, HOST_KEY, sample_config


def test_default_is_https():
    assert DEFAULT_EGRESS_CHECK_URL.startswith("https://") and BridgeCfg().egress_check_url == DEFAULT_EGRESS_CHECK_URL


@pytest.mark.parametrize("url", ["http://echo.example.com/", "ftp://x", "echo.example.com"])
def test_non_https_rejected(url):
    with pytest.raises(ValidationError):
        BridgeCfg(egress_check_url=url)


def _alias(**kw):
    return AliasCfg(host="h.example.com", user="u", host_key_fingerprint=HOST_FP, host_key=HOST_KEY, **kw)


def test_empty_url_requires_every_alias_allow_any_source():
    ok = sample_config(bridge=BridgeCfg(egress_check_url=""), aliases={"a": _alias(allow_any_source=True)})
    assert ok.bridge.egress_check_url == ""
    with pytest.raises(ValidationError, match="allow_any_source"):
        sample_config(bridge=BridgeCfg(egress_check_url=""), aliases={"a": _alias(allow_any_source=True), "b": _alias(egress_cidrs=("198.51.100.7/32",))})
