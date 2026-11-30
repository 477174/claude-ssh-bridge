import pytest

from csb.config.schema import AliasCfg, AuthCfg, Config, TunnelCfg
from tests.fakes.samples import HOST_FP, HOST_KEY

PUB = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample csb-bridge@host1"


def make_cfg(**over):
    base = {
        "auth": AuthCfg(allowed_emails=("me@example.com",), audience="aud-tag",
                     team_domain="myteam.cloudflareaccess.com"),
        "tunnel": TunnelCfg(hostname="csb.example.com", name="my-tunnel",
                         credentials_file="/etc/csb-test/cred.json"),
        "aliases": {
            "prod-db": AliasCfg(host="db.example.com", user="deploy", host_key_fingerprint=HOST_FP, host_key=HOST_KEY,
                                egress_cidrs=("198.51.100.7/32",)),
            "web-1": AliasCfg(host="web.example.com", user="deploy", host_key_fingerprint=HOST_FP, host_key=HOST_KEY,
                              proxy_jump="prod-db"),
        },
    }
    base.update(over)
    return Config(**base)


@pytest.fixture
def cfg():
    return make_cfg()
