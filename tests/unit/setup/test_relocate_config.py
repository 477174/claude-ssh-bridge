"""Migration/setup relocate a config the service user could replace to the root-owned /etc/csb path (executor refuses it otherwise)."""
import os
import tomllib

import pytest

from csb.adapters.legacy_cleaner import SystemLegacyFiles
from csb.config.schema import Config

_root = pytest.mark.skipif(os.geteuid() != 0, reason="chown needs root")

CFG = 'schema_version = 2\n[server]\nservice_user = "root"\n[auth]\nprovider = "builtin"\n[tunnel]\nprovider = "none"\nhostname = "t.example.com"\n[aliases.web]\n'


def _rig(tmp_path, *, home_mode):
    home = tmp_path / "home" / "csb" / ".config" / "csb"
    home.mkdir(parents=True)
    home.chmod(home_mode)
    old = home / "config.toml"
    old.write_text(CFG)
    etc = tmp_path / "etc" / "csb"
    etc.mkdir(parents=True)
    ptr = etc / "config-path"
    ptr.write_text(f"{old}\n")
    return old, etc / "config.toml", ptr


@_root
def test_relocates_untrusted_config_with_backup_and_pointer(tmp_path):
    old, new, ptr = _rig(tmp_path, home_mode=0o777)  # a dir the service user can write
    assert SystemLegacyFiles(pointer=None, service_home=lambda: None, pointer_file=ptr).relocate_config(new) == old
    assert Config.model_validate(tomllib.loads(new.read_text())).aliases.keys() == {"web"}
    assert oct(new.stat().st_mode & 0o777) == "0o640" and new.stat().st_uid == 0
    assert (new.parent / "config.toml.relocated.bak").read_text() == CFG and not old.exists()
    assert ptr.read_text() == f"{new}\n"


@_root
def test_trusted_config_left_alone_and_rerun_idempotent(tmp_path):
    old, new, ptr = _rig(tmp_path, home_mode=0o755)
    f = SystemLegacyFiles(pointer=None, service_home=lambda: None, pointer_file=ptr)
    assert f.relocate_config(new) is None and old.exists() and not new.exists()
    old.parent.chmod(0o777)
    assert f.relocate_config(new) == old and f.relocate_config(new) is None


async def test_legacy_step_pending_when_only_relocation_needed():
    from pathlib import Path

    from csb.application.setup_steps.base import Deps
    from csb.application.setup_steps.host_steps import Legacy
    from csb.ports import SetupContext, SetupOptions
    from tests.fakes.setup import FakeMigrate, FakeSetupPrompter, make_world_fakes
    w, probe, prov, daemon, host = make_world_fakes()
    m = FakeMigrate(w)
    m.needs_relocation = lambda ctx: True
    st = Legacy(Deps(FakeSetupPrompter(), probe, prov, daemon, host, migrate=m))
    assert (await st.detect(SetupContext(SetupOptions(), Path("/etc/csb/config.toml"), {}))).status == "pending"


@_root
def test_v1_config_is_left_to_the_conversion(tmp_path):
    old, new, ptr = _rig(tmp_path, home_mode=0o777)
    old.write_text("schema_version = 1\n[vault]\n")
    f = SystemLegacyFiles(pointer=None, service_home=lambda: None, pointer_file=ptr)
    assert not f.needs_relocation(new) and f.relocate_config(new) is None and old.exists()
