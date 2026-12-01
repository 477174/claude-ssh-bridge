import os
import pwd

import pytest

from csb.config.loader import check_config_perms, config_hash, load_config, parse_config, state_path
from csb.config.schema import AliasCfg, TunnelCfg
from csb.config.store import TomlConfigStore
from csb.errors import ConfigError, InsecurePermissionsError
from tests.unit.config.conftest import make_cfg


def _store(tmp_path, **kw):
    return TomlConfigStore(tmp_path / "config.toml", kw.pop("state_dir", tmp_path), owner_uid=None, **kw)


def test_roundtrip_and_mode(tmp_path, cfg):
    s = TomlConfigStore(tmp_path / "c" / "config.toml", tmp_path / "st", owner_uid=None)
    s.save(cfg)
    assert oct(os.stat(s.path()).st_mode & 0o777) == "0o600"
    assert s.load() == cfg
    assert config_hash(s.load()) == config_hash(cfg)


def test_atomic_no_tmp_left(tmp_path, cfg):
    s = _store(tmp_path)
    s.save(cfg)
    s.save(cfg)
    assert [p.name for p in tmp_path.iterdir()] == ["config.toml"]


def test_0640_ok_and_extra_forbidden(tmp_path, cfg):
    s = _store(tmp_path, file_mode=0o640)
    s.save(cfg)
    assert s.load() == cfg
    with pytest.raises(ConfigError):
        parse_config(s.path().read_text() + "\nbogus = 1\n")


def test_v1_config_refused_with_migrate_hint():
    for text in ('schema_version = 1\n[tunnel]\nhostname = "h.example.org"\n', '[vault]\ndir = "x"\n', "[ticket]\nkey_dir = 'x'\n"):
        with pytest.raises(ConfigError, match="sudo csb migrate") as ei:
            parse_config(text)
        assert ei.value.details["fix_hint"] == "sudo csb migrate"


def test_old_alias_fields_rejected():
    with pytest.raises(ConfigError):
        parse_config('[auth]\nprovider="builtin"\n[tunnel]\nhostname="h.example.org"\n[aliases.a]\nhost="x"\n')


def test_secret_file_too_open(tmp_path):
    sec = tmp_path / "tok"
    sec.write_text("x")
    sec.chmod(0o644)
    s = _store(tmp_path)
    s.save(make_cfg(tunnel=TunnelCfg(hostname="csb.example.com", api_token_file=str(sec))))
    with pytest.raises(InsecurePermissionsError):
        s.load()
    sec.chmod(0o600)
    s.load()


@pytest.mark.parametrize("name", ["bad name", "a;b", "x" * 65, "", "-x", ".x"])
def test_alias_name_invalid(name):
    with pytest.raises(ValueError):
        make_cfg(aliases={name: AliasCfg()})


def test_state_default_missing_corrupt(tmp_path):
    s = TomlConfigStore(tmp_path / "c.toml", tmp_path / "st", owner_uid=None)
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


def test_config_must_be_owned_by_root(tmp_path, cfg):
    s = _store(tmp_path, file_mode=0o640)
    s.save(cfg)
    check_config_perms(s.path(), owner_uid=os.geteuid())
    with pytest.raises(InsecurePermissionsError, match="owned by uid"):
        check_config_perms(s.path(), owner_uid=os.geteuid() + 1)


def test_state_path_relative_is_state_dir(tmp_path):
    assert state_path("tunnel-credentials.json", tmp_path) == tmp_path / "tunnel-credentials.json"
    assert state_path("/abs/x", tmp_path).as_posix() == "/abs/x"


def test_state_dir_is_service_user_state_when_not_current_user(tmp_path, cfg, monkeypatch):
    other = pwd.struct_passwd(("svc", "x", os.geteuid() + 1, 1, "", str(tmp_path / "home"), "/bin/false"))
    monkeypatch.setattr("csb.config.store.pwd.getpwnam", lambda n: other)
    s = TomlConfigStore(tmp_path / "c.toml", owner_uid=None)
    s.save(cfg)
    assert s.state_dir() == tmp_path / "home" / ".local" / "state" / "csb"


def test_state_dir_xdg_when_missing(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    assert TomlConfigStore(tmp_path / "none.toml").state_dir() == tmp_path / "xdg" / "csb"
