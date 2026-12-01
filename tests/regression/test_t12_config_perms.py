import os

import pytest

from csb.config.store import TomlConfigStore
from csb.errors import InsecurePermissionsError
from tests.unit.config.conftest import make_cfg


def _store(tmp_path):
    s = TomlConfigStore(tmp_path / "config.toml", tmp_path, file_mode=0o640, owner_uid=None)
    s.save(make_cfg())
    return s


@pytest.mark.parametrize("mode", [0o644, 0o604, 0o602, 0o660, 0o620, 0o666, 0o777])
def test_t12_perms_too_open_refused(tmp_path, mode):
    s = _store(tmp_path)
    s.path().chmod(mode)
    with pytest.raises(InsecurePermissionsError):
        s.load()


@pytest.mark.parametrize("mode", [0o600, 0o640, 0o400])
def test_t12_ok_modes_accepted(tmp_path, mode):
    s = _store(tmp_path)
    s.path().chmod(mode)
    s.load()


def test_t12_service_cannot_write_config(tmp_path):
    """Config owned by the service user (or group-writable) is refused."""
    from csb.config.loader import load_config
    s = _store(tmp_path)
    with pytest.raises(InsecurePermissionsError):
        load_config(s.path(), service_uid=os.geteuid(), owner_uid=None)


def test_t12_config_must_be_root_owned(tmp_path):
    """Amendment 13: the executor allowlist lives in the config; a config not owned by the required uid is refused."""
    from csb.config.loader import load_config
    s = _store(tmp_path)
    with pytest.raises(InsecurePermissionsError, match="owned by uid"):
        load_config(s.path(), owner_uid=os.geteuid() + 1)
    load_config(s.path(), owner_uid=os.geteuid())
