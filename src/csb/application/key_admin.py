"""Bridge key admin. Key material handling is behind the KeyStore port (implemented in composition)."""
from __future__ import annotations

from typing import Protocol

from csb.ports import ConfigStore


class KeyStore(Protocol):
    def generate(self, *, force: bool) -> str: ...  # returns the public key line
    def public_key(self) -> str: ...
    def rotate_stage(self) -> str: ...  # new key next to the old one; returns new public line
    def rotate_commit(self) -> None: ...  # replace old by staged
    def revoke(self) -> None: ...  # make the private key unusable (chmod 000 + rename)


class KeyAdmin:
    def __init__(self, *, keys: KeyStore, store: ConfigStore) -> None:
        self._keys, self._store = keys, store

    def _clear_revoked(self) -> None:
        s = {k: v for k, v in self._store.read_state().items() if k not in ("unreadable", "key_revoked")}
        self._store.write_state({**s, "key_revoked": False})

    def generate(self, *, force: bool = False) -> str:
        pub = self._keys.generate(force=force)
        self._clear_revoked()
        return pub

    def show_pub(self) -> str:
        return self._keys.public_key()

    def rotate(self, *, commit: bool = False) -> str:
        """Without commit: stage a new key and return its public line (install it on targets first)."""
        if commit:
            self._keys.rotate_commit()
            self._clear_revoked()
            return self._keys.public_key()
        return self._keys.rotate_stage()
