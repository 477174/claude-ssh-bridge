import pytest
from pydantic import ValidationError

from csb.adapters.mcp_server import McpServer, build_mcp
from csb.config.schema import ServerCfg
from csb.errors import ConfigError


def test_t1_non_loopback_bind_rejected():
    for host in ("0.0.0.0", "::", "192.0.2.10", "localhost"):
        with pytest.raises(ValidationError):
            ServerCfg(bind_host=host)


def test_t1_adapter_refuses_non_loopback_even_if_schema_bypassed():
    cfg = ServerCfg.model_construct(bind_host="0.0.0.0", port=8765, path="/mcp")
    with pytest.raises(ConfigError):
        build_mcp(object(), cfg, "csb.example.com")  # type: ignore[arg-type]
    with pytest.raises(ConfigError):
        McpServer(object(), cfg)  # type: ignore[arg-type]
