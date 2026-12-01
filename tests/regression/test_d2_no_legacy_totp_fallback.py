"""D2: with a vault configured (even absent/locked) TOTP never falls back to the plaintext legacy totp.secret."""
from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest

from csb import composition as c
from csb.domain import totp
from csb.errors import BridgeLockedError
from tests.fakes.samples import sample_config
from tests.unit.application.test_composition import write_cfg


@pytest.mark.parametrize("vault_exists", [False, True])
def test_d2_totp_ignores_plaintext_when_vault_absent_or_locked(tmp_path, monkeypatch, vault_exists):
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path / "run"))
    cfg_path = write_cfg(tmp_path, auth=sample_config().auth.model_copy(update={"provider": "builtin"}))
    app = c.build(cfg_path, check_perms=False, state_dir=tmp_path / "state")
    assert app.totp is not None
    secret = totp.b32(totp.new_secret())
    legacy = tmp_path / "state" / "totp.secret"
    legacy.parent.mkdir(parents=True, exist_ok=True)
    legacy.write_text(json.dumps({"v": 1, "secret_b32": secret, "confirmed": True}))
    legacy.chmod(0o600)
    if vault_exists:
        app.vault.init("correct horse battery 42!")  # type: ignore[union-attr]
        app.vault.lock("cli")  # type: ignore[union-attr]
    code = totp.code_at(totp.from_b32(secret), datetime.now(UTC)) if hasattr(totp, "code_at") else "000000"
    with pytest.raises(BridgeLockedError):
        app.totp.match(code, datetime.now(UTC), 1)
    if vault_exists:
        with pytest.raises(BridgeLockedError):
            app.totp.confirmed()  # reads the vault only
