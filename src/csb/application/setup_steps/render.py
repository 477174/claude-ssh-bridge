"""Config generation: merge wizard answers into the existing config dict and emit TOML (stdlib only)."""
from __future__ import annotations

import json
import tomllib
from pathlib import PurePosixPath
from typing import Any

from csb.config.schema import Config
from csb.errors import ConfigError


def _scalar(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return repr(v)
    if isinstance(v, (list, tuple)):
        return "[" + ", ".join(_scalar(x) for x in v) + "]"
    return json.dumps(str(v), ensure_ascii=False)


def _key(k: str) -> str:
    return k if k and all(c.isalnum() or c in "_-" for c in k) else json.dumps(k)


def to_toml(d: dict[str, Any], path: tuple[str, ...] = ()) -> str:
    out = [f"{_key(k)} = {_scalar(v)}" for k, v in d.items() if not isinstance(v, dict) and v is not None]
    tables = [(k, v) for k, v in d.items() if isinstance(v, dict)]
    text = "\n".join(out) + ("\n" if out else "")
    for k, v in tables:
        p = (*path, _key(k))
        text += f"\n[{'.'.join(p)}]\n" + to_toml(v, p)
    return text


def render_config(existing: Config | None, *, service_user: str, hostname: str, tunnel_name: str, credentials_file: str,
                  aliases: dict[str, dict[str, Any]]) -> str:
    """aliases: name -> AliasCfg fields (host,user,port,host_key_fingerprint,host_key,egress_cidrs). Validated before returning."""
    base: dict[str, Any] = existing.model_dump(mode="json", exclude_defaults=True, exclude_none=True) if existing else {}
    base["schema_version"] = 1
    base.setdefault("server", {})["service_user"] = service_user
    base["auth"] = {**base.get("auth", {}), "provider": "builtin"}
    base.setdefault("approval", {})["grant_channels"] = ["cli"]
    # Absolute key path anchors the state dir (store.state_dir = key_path/../..): root (target plan/install) and the service user
    # (daemon) must resolve the SAME state, not root's ~/.local/state.
    state = PurePosixPath(credentials_file).parent
    base.setdefault("ssh", {})["key_path"] = str(state / "ssh" / "id_ed25519")
    # agent.sock + materialised tunnel credential live under the state dir too: the unit sandbox hides /run/user, and the CLI (doctor,
    # approve, on) must find the daemon's vault session at the same place.
    base.setdefault("vault", {})["runtime_dir"] = str(state / "run")
    base["tunnel"] = {**base.get("tunnel", {}), "provider": "cloudflare", "hostname": hostname, "name": tunnel_name,
                      "credentials_file": credentials_file}
    old = base.get("aliases", {})
    base["aliases"] = {n: {**old.get(n, {}), **a} for n, a in aliases.items()}
    text = to_toml(base)
    try:
        Config.model_validate(tomllib.loads(text))
    except Exception as e:  # pydantic ValidationError / TOMLDecodeError
        raise ConfigError(f"generated config is invalid: {type(e).__name__}") from e
    return text
