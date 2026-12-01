"""TotpVerifier adapter: JSON {v, secret_b32, confirmed}. H14: with a `SecretVault` the document lives encrypted under vault name
"totp" (enrol/reset/confirm/match require the unlocked vault => BridgeLockedError); without one, a 0600 file (legacy/tests)."""
from __future__ import annotations

import contextlib
import json
import os
import stat
from datetime import datetime
from pathlib import Path

from csb.domain import totp
from csb.errors import (
    BridgeLockedError,
    ConfigError,
    CsbError,
    InsecurePermissionsError,
    TotpNotEnrolledError,
)
from csb.messages import NO_VAULT_MSG
from csb.ports import SecretVault, TotpEnrolment

VAULT_NAME = "totp"


class TotpFileVerifier:
    def __init__(self, path: Path, *, owner: tuple[int, int] | None = None, vault: SecretVault | None = None) -> None:
        """`owner` (uid, gid): chown the file after writing, honoured only when running as root (euid 0). `vault`: store encrypted instead of at `path`."""
        self._path = Path(path)
        self._owner = owner
        self._vault = vault

    @staticmethod
    def _parse(raw: bytes, where: str) -> dict[str, object]:
        try:
            d = json.loads(raw)
            if not (isinstance(d, dict) and isinstance(d["secret_b32"], str) and isinstance(d["confirmed"], bool)):
                raise ValueError  # noqa: TRY004  (caught below -> ConfigError)
            totp.from_b32(d["secret_b32"])
        except (ValueError, KeyError) as e:
            raise ConfigError("totp secret file is corrupt", path=where) from e
        return d

    def _read_vault(self) -> dict[str, object] | None:
        assert self._vault is not None
        try:
            raw = self._vault.get(VAULT_NAME)
        except BridgeLockedError:
            raise
        except CsbError:  # absent entry
            return None
        return self._parse(raw, VAULT_NAME)

    def _no_vault(self) -> bool:
        """A vault is wired but not provisioned yet (pre-`csb secrets encrypt`): enrolment stays on the 0600 file, which `secrets encrypt` migrates."""
        exists = getattr(self._vault, "exists", None)
        return self._vault is not None and exists is not None and not exists()

    def _read(self) -> dict[str, object] | None:
        if self._vault is not None and not self._no_vault():
            return self._read_vault()
        try:
            fd = os.open(self._path, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return None
        with os.fdopen(fd, "rb") as f:
            if stat.S_IMODE(os.fstat(f.fileno()).st_mode) & 0o077:
                raise InsecurePermissionsError("totp secret file must be 0600", path=str(self._path))
            return self._parse(f.read(), str(self._path))

    def _write(self, secret_b32: str, confirmed: bool, label: str = "csb", account: str = "csb") -> None:
        if self._vault is not None and not self._no_vault():
            if not self._vault.unlocked:
                raise BridgeLockedError("vault locked: run `csb on`")
            doc = {"v": 1, "secret_b32": secret_b32, "confirmed": confirmed, "label": label, "account": account}
            self._vault.put(VAULT_NAME, json.dumps(doc).encode())
            return
        self._path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._path.with_name(f".{self._path.name}.{os.getpid()}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "w") as f:
                json.dump({"v": 1, "secret_b32": secret_b32, "confirmed": confirmed, "label": label, "account": account}, f)
                f.flush()
                os.fsync(f.fileno())
            if self._owner is not None and os.geteuid() == 0:
                os.chown(tmp, *self._owner)
            os.replace(tmp, self._path)
        except BaseException:
            with contextlib.suppress(OSError):
                tmp.unlink()
            raise

    def _need(self) -> dict[str, object]:
        d = self._read()
        if d is None:
            raise TotpNotEnrolledError("totp not enrolled; run `csb auth totp enroll`")
        return d

    def enrolled(self) -> bool:
        return self._read() is not None

    def confirmed(self) -> bool:
        d = self._read()
        return bool(d and d["confirmed"])

    def enrol(self, *, label: str, account: str) -> TotpEnrolment:
        s = totp.b32(totp.new_secret())
        self._write(s, False, label, account)
        return TotpEnrolment(secret_b32=s, otpauth_uri=totp.otpauth_uri(s, label, account))

    def show_enrolment(self) -> TotpEnrolment:
        d = self._need()
        if d["confirmed"]:
            raise ConfigError("totp already confirmed; use `csb auth totp reset`")
        s = str(d["secret_b32"])
        return TotpEnrolment(secret_b32=s, otpauth_uri=totp.otpauth_uri(s, str(d.get("label", "csb")), str(d.get("account", "csb"))))

    def mark_confirmed(self) -> None:
        d = self._need()
        self._write(str(d["secret_b32"]), True, str(d.get("label", "csb")), str(d.get("account", "csb")))

    def match(self, code: str, at: datetime, window: int) -> int | None:
        if self._no_vault():  # D2: never verify logins against the plaintext legacy secret when a vault is required
            raise BridgeLockedError(NO_VAULT_MSG)
        return totp.match_step(totp.from_b32(str(self._need()["secret_b32"])), code, at, window)
