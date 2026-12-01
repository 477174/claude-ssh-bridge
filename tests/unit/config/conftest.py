import pytest

from csb.config.schema import AliasCfg, AuthCfg, Config, ExecutorCfg, TunnelCfg


def make_cfg(**over):
    base = {
        "auth": AuthCfg(provider="builtin"),
        "tunnel": TunnelCfg(hostname="csb.example.com", name="my-tunnel", credentials_file="tunnel-credentials.json"),
        "executor": ExecutorCfg(owner="alice"),
        "aliases": {"prod-db": AliasCfg(), "web-1": AliasCfg(read_patterns=("ls /srv/*",))},
    }
    base.update(over)
    return Config(**base)


@pytest.fixture
def cfg():
    return make_cfg()
