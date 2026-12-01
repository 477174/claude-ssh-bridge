"""H14 file vault: scrypt(passphrase) -> KEK wraps a random DEK; each secret AES-256-GCM(DEK, AAD="csb-secret:"+name).
Layout per docs/CONTRACT-AMENDMENT-8.md. Plaintext lives only in bytearrays (zeroed best-effort on lock)."""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Literal

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from csb.adapters.passphrase import check_strength, normalize
from csb.config.schema import VaultCfg
from csb.errors import BridgeLockedError, CsbError, UnlockFailedError
from csb.events import BridgeLocked, BridgeUnlocked, Event
from csb.ports import Clock

NAME_RE = re.compile(r"^(ssh_key|totp|tunnel_credential|ticket/[A-Za-z0-9._-]{1,64})$")
AAD_V = b"csb-vault-v1"
MIN_MAXMEM = 256 * 1024 * 1024


def _zero(b: bytearray) -> None:
    for i in range(len(b)):
        b[i] = 0


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    dfd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def _kdf(passphrase: str, salt: bytes, log2_n: int, r: int, p: int) -> bytes:
    n = 1 << log2_n
    return hashlib.scrypt(normalize(passphrase).encode(), salt=salt, n=n, r=r, p=p, dklen=32,
                          maxmem=max(MIN_MAXMEM, 130 * n * r))


def _params_aad(h: Mapping[str, object]) -> bytes:
    keys = {k: h[k] for k in ("kdf", "log2_n", "r", "p", "salt")}
    return AAD_V + json.dumps(keys, sort_keys=True, separators=(",", ":")).encode()


class FileSecretVault:
    def __init__(self, cfg: VaultCfg, clock: Clock, *, vault_dir: Path,
                 plaintext_paths: Mapping[str, str] | None = None,
                 emit: Callable[[Event], None] | None = None) -> None:
        self._cfg = cfg
        self._clock = clock
        self._dir = Path(vault_dir)
        self._plain = dict(plaintext_paths or {})
        self._emit = emit or (lambda _e: None)
        self._dek: bytearray | None = None
        self._secrets: dict[str, bytearray] = {}

    # ---- state ----
    @property
    def unlocked(self) -> bool:
        return self._dek is not None

    @property
    def _vault_file(self) -> Path:
        return self._dir / "vault.json"

    def _enc(self, name: str) -> Path:
        if not NAME_RE.match(name):
            raise CsbError(f"invalid secret name {name!r}")
        return self._dir / f"{name}.enc"

    def _need(self) -> bytearray:
        if self._dek is None:
            raise BridgeLockedError("bridge is locked; run `csb on`")
        return self._dek

    # ---- header ----
    def _wrap(self, kek: bytes, dek: bytes, log2_n: int, salt: bytes) -> None:
        h: dict[str, object] = {"v": 1, "kdf": "scrypt", "log2_n": log2_n, "r": 8, "p": 1, "salt": salt.hex()}
        nonce = os.urandom(12)
        h["nonce"] = nonce.hex()
        h["wrapped_dek"] = AESGCM(kek).encrypt(nonce, dek, _params_aad(h)).hex()
        _atomic_write(self._vault_file, json.dumps(h, sort_keys=True).encode())

    def _read_header(self) -> dict[str, object]:
        try:
            h = json.loads(self._vault_file.read_text())
            if h["v"] != 1 or h["kdf"] != "scrypt":
                raise ValueError
            int(h["log2_n"]); int(h["r"]); int(h["p"])
            bytes.fromhex(h["salt"]); bytes.fromhex(h["nonce"]); bytes.fromhex(h["wrapped_dek"])
            return dict(h)
        except (OSError, ValueError, KeyError, TypeError):
            raise UnlockFailedError("unlock failed") from None

    def _unwrap(self, passphrase: str) -> tuple[bytes, bytes, dict[str, object]]:
        h = self._read_header()
        log2_n = int(h["log2_n"])  # type: ignore[call-overload]
        if not 10 <= log2_n <= 22:
            raise UnlockFailedError("unlock failed")
        salt = bytes.fromhex(str(h["salt"]))
        try:
            kek = _kdf(passphrase, salt, log2_n, int(h["r"]), int(h["p"]))  # type: ignore[call-overload]
            dek = AESGCM(kek).decrypt(bytes.fromhex(str(h["nonce"])), bytes.fromhex(str(h["wrapped_dek"])), _params_aad(h))
        except (InvalidTag, ValueError, MemoryError):
            raise UnlockFailedError("unlock failed") from None
        return kek, dek, h

    # ---- port ----
    def init(self, passphrase: str) -> None:
        check_strength(passphrase, self._cfg.min_passphrase_len, self._cfg.min_entropy_bits)
        if self._vault_file.exists():
            raise CsbError("vault already exists (use `csb secrets set-passphrase`, or `csb secrets reset` to destroy)")
        self._dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self._dir, 0o700)
        salt, dek = os.urandom(16), os.urandom(32)
        self._wrap(_kdf(passphrase, salt, self._cfg.scrypt_log2_n, 8, 1), dek, self._cfg.scrypt_log2_n, salt)
        self._dek, self._secrets = bytearray(dek), {}

    def unlock(self, passphrase: str, *, peer_uid: int | None = None) -> None:
        kek, dek, h = self._unwrap(passphrase)
        if int(h["log2_n"]) < self._cfg.scrypt_log2_n:  # type: ignore[call-overload]
            salt = os.urandom(16)
            self._wrap(_kdf(passphrase, salt, self._cfg.scrypt_log2_n, 8, 1), dek, self._cfg.scrypt_log2_n, salt)
        del kek
        self._dek = bytearray(dek)
        self._secrets = {}
        for f in sorted(self._dir.rglob("*.enc")):
            name = f.relative_to(self._dir).as_posix()[:-4]
            try:
                self._secrets[name] = bytearray(self._decrypt(name, dek))
            except CsbError:
                continue  # corrupt/tampered: get() reports it; others stay usable
        self._emit(BridgeUnlocked(at=self._clock.now()))

    def lock(self, reason: Literal["off", "idle", "panic", "stop", "cli"]) -> None:
        was = self._dek is not None
        if self._dek is not None:
            _zero(self._dek)
        for b in self._secrets.values():
            _zero(b)
        self._dek, self._secrets = None, {}
        if was:
            self._emit(BridgeLocked(at=self._clock.now(), reason=reason))

    def _decrypt(self, name: str, dek: bytes | bytearray) -> bytes:
        try:
            blob = self._enc(name).read_bytes()
            return AESGCM(bytes(dek)).decrypt(blob[:12], blob[12:], b"csb-secret:" + name.encode())
        except (InvalidTag, OSError, ValueError):
            raise CsbError(f"secret {name!r} unreadable or tampered") from None

    def get(self, name: str) -> bytes:
        self._need()
        if name in self._secrets:
            return bytes(self._secrets[name])
        if self._enc(name).exists():
            raise CsbError(f"secret {name!r} unreadable or tampered")
        raise CsbError(f"secret {name!r} not found")

    def put(self, name: str, secret: bytes) -> None:
        dek = self._need()
        nonce = os.urandom(12)
        _atomic_write(self._enc(name), nonce + AESGCM(bytes(dek)).encrypt(nonce, secret, b"csb-secret:" + name.encode()))
        old = self._secrets.get(name)
        if old is not None:
            _zero(old)
        self._secrets[name] = bytearray(secret)

    def change_passphrase(self, old: str, new: str) -> None:
        check_strength(new, self._cfg.min_passphrase_len, self._cfg.min_entropy_bits)
        _kek, dek, h = self._unwrap(old)
        salt = os.urandom(16)
        log2_n = max(int(h["log2_n"]), self._cfg.scrypt_log2_n)  # type: ignore[call-overload]
        self._wrap(_kdf(new, salt, log2_n, 8, 1), dek, log2_n, salt)

    def migrate_plaintext(self, paths: dict[str, str], discard: tuple[str, ...] = ()) -> list[str]:
        """Encrypt plaintext secrets. Names in `discard` are shredded WITHOUT being migrated (exposed secrets: re-provision)."""
        self._need()
        for n in discard:
            if n in paths and Path(paths[n]).exists():
                self._shred(Path(paths.pop(n)))
        todo = {n: Path(p) for n, p in paths.items() if Path(p).exists()}
        data = {n: p.read_bytes() for n, p in todo.items()}
        for n, b in data.items():
            self.put(n, b)
        for n, b in data.items():  # verify from disk before any plaintext is touched
            if self._decrypt(n, self._need()) != b:
                raise CsbError(f"verification failed for {n!r}; plaintext kept")
        for n, p in todo.items():
            self._shred(p)
        return sorted(todo)

    @staticmethod
    def _shred(p: Path) -> None:
        try:
            size = p.stat().st_size
            with open(p, "r+b") as f:
                f.write(b"\0" * size)
                f.flush()
                os.fsync(f.fileno())
        finally:
            p.unlink(missing_ok=True)

    def plaintext_leftovers(self) -> list[str]:
        return sorted(n for n, p in self._plain.items() if Path(p).exists())

    # ---- adapter extras (not in the port) ----
    def exists(self) -> bool:
        return self._vault_file.exists()

    def reset(self) -> None:
        """`csb secrets reset`: destroy the vault (all .enc + vault.json)."""
        self.lock("cli")
        for f in [*self._dir.rglob("*.enc"), self._vault_file]:
            f.unlink(missing_ok=True)

    def kdf_log2_n(self) -> int | None:
        try:
            return int(json.loads(self._vault_file.read_text())["log2_n"])
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def perm_problems(self) -> list[str]:
        bad: list[str] = []
        if self._dir.exists() and self._dir.stat().st_mode & 0o077:
            bad.append(f"{self._dir} must be 0700")
        for f in [*self._dir.rglob("*.enc"), self._vault_file]:
            if f.exists() and f.stat().st_mode & 0o077:
                bad.append(f"{f} must be 0600")
        return bad
