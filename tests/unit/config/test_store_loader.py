import os

import pytest

from csb.config.loader import config_hash, load_config, parse_config
from csb.config.schema import AliasCfg
from csb.config.store import TomlConfigStore
from csb.errors import ConfigError, InsecurePermissionsError
from tests.fakes.samples import HOST_FP, HOST_KEY
from tests.unit.config.conftest import make_cfg


def test_roundtrip_and_mode(tmp_path, cfg):
    s = TomlConfigStore(tmp_path / "c" / "config.toml", tmp_path / "st")
    s.save(cfg)
    assert oct(os.stat(s.path()).st_mode & 0o777) == "0o600"
    assert s.load() == cfg
    assert config_hash(s.load()) == config_hash(cfg)


def test_atomic_no_tmp_left(tmp_path, cfg):
    s = TomlConfigStore(tmp_path / "config.toml", tmp_path)
    s.save(cfg)
    s.save(cfg)
    assert [p.name for p in tmp_path.iterdir()] == ["config.toml"]


def test_0640_ok_and_extra_forbidden(tmp_path, cfg):
    s = TomlConfigStore(tmp_path / "config.toml", tmp_path, file_mode=0o640)
    s.save(cfg)
    assert s.load() == cfg
    with pytest.raises(ConfigError):
        parse_config(s.path().read_text() + "\nbogus = 1\n")


def test_secret_file_too_open(tmp_path):
    sec = tmp_path / "tok"
    sec.write_text("x")
    sec.chmod(0o644)
    from csb.config.schema import TunnelCfg
    cfg = make_cfg(tunnel=TunnelCfg(hostname="csb.example.com", api_token_file=str(sec)))
    s = TomlConfigStore(tmp_path / "config.toml", tmp_path)
    s.save(cfg)
    with pytest.raises(InsecurePermissionsError):
        s.load()
    sec.chmod(0o600)
    s.load()


def test_key_too_open(tmp_path):
    from csb.config.schema import SshCfg
    key = tmp_path / "k"
    key.write_text("x")
    key.chmod(0o640)
    s = TomlConfigStore(tmp_path / "config.toml", tmp_path)
    s.save(make_cfg(ssh=SshCfg(key_path=str(key))))
    with pytest.raises(InsecurePermissionsError):
        s.load()


def test_proxy_jump_must_be_alias(tmp_path):
    bad = make_cfg(aliases={"a": AliasCfg(host="h.example.com", user="u", host_key_fingerprint=HOST_FP, host_key=HOST_KEY,
                                          proxy_jump="nope")})
    with pytest.raises(ConfigError):
        TomlConfigStore(tmp_path / "c.toml", tmp_path).save(bad)


@pytest.mark.parametrize("name", ["bad name", "a;b", "x" * 65, ""])
def test_alias_name_invalid(tmp_path, name):
    bad = make_cfg(aliases={name: AliasCfg(host="h.example.com", user="u", host_key_fingerprint=HOST_FP, host_key=HOST_KEY)})
    with pytest.raises(ConfigError):
        TomlConfigStore(tmp_path / "c.toml", tmp_path).save(bad)


def test_unsafe_host_rejected(tmp_path):
    bad = make_cfg(aliases={"a": AliasCfg(host="h.example.com\nProxyCommand x", user="u",
                                          host_key_fingerprint=HOST_FP, host_key=HOST_KEY)})
    with pytest.raises(ConfigError):
        TomlConfigStore(tmp_path / "c.toml", tmp_path).save(bad)


def test_state_default_missing_corrupt(tmp_path):
    s = TomlConfigStore(tmp_path / "c.toml", tmp_path / "st")
    assert s.read_state()["enabled"] is False
    s.write_state({"enabled": True, "panic_locked": False})
    assert s.read_state()["enabled"] is True
    assert oct(os.stat(tmp_path / "st" / "state.json").st_mode & 0o777) == "0o600"
    (tmp_path / "st" / "state.json").write_text("{not json")
    st = s.read_state()
    assert st["enabled"] is False and st["unreadable"] is True


def test_load_missing(tmp_path):
    with pytest.raises(ConfigError):
        load_config(tmp_path / "nope.toml")


def test_state_dir_from_config_key_path(tmp_path, cfg, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    k = tmp_path / "data" / "csb" / "ssh" / "id_ed25519"
    p = tmp_path / "c.toml"
    st = TomlConfigStore(p)
    st.save(cfg.model_copy(update={"ssh": cfg.ssh.model_copy(update={"key_path": str(k)})}))
    assert st.state_dir() == tmp_path / "data" / "csb"


def test_state_dir_xdg_when_default_or_missing(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    assert TomlConfigStore(tmp_path / "none.toml").state_dir() == tmp_path / "xdg" / "csb"
