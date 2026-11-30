"""`SshConfigResolver` adapter: the user's effective ssh settings for an alias via `ssh -G <alias>` (argv, no shell, timeout)."""
from __future__ import annotations

from csb.adapters.ssh_openssh import ALIAS_RE, run_capped
from csb.errors import SshError
from csb.ports import SshHostConfig

_TIMEOUT_S = 10
_MAX_OUT = 262144
DEFAULT_PORT = 22


def parse_g(text: str) -> SshHostConfig:
    """Parse `ssh -G` output (lower-case `key value` lines; identityfile repeats)."""
    kv: dict[str, str] = {}
    ids: list[str] = []
    for line in text.splitlines():
        key, _, val = line.partition(" ")
        if key == "identityfile":
            ids.append(val.strip())
        elif key and key not in kv:
            kv[key] = val.strip()
    pj = kv.get("proxyjump")
    try:
        port = int(kv.get("port", DEFAULT_PORT))
    except ValueError:
        raise SshError("ssh -G returned an invalid port") from None
    return SshHostConfig(hostname=kv.get("hostname", ""), user=kv.get("user") or None, port=port,
                         proxy_jump=None if pj in (None, "", "none") else pj, identity_files=tuple(ids))


class SshGResolver:
    def __init__(self, ssh_bin: str = "ssh", *, timeout_s: float = _TIMEOUT_S) -> None:
        self._bin, self._timeout = ssh_bin, timeout_s

    async def resolve(self, alias: str) -> SshHostConfig:
        if not ALIAS_RE.match(alias) or alias.startswith("-"):
            raise SshError(f"invalid alias {alias!r}")
        try:
            rc, out, err, _trunc, _ms = await run_capped([self._bin, "-G", "--", alias], timeout_s=self._timeout, max_bytes=_MAX_OUT)
        except FileNotFoundError:
            raise SshError(f"ssh binary {self._bin!r} not found", missing_binary=True) from None
        if rc != 0:
            raise SshError(f"ssh -G {alias} failed: {err.decode(errors='replace').strip()[:200]}")
        return parse_g(out.decode(errors="replace"))
