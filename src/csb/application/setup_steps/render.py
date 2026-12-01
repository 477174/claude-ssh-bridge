"""Config generation (schema 2): merge wizard answers into the existing config dict and emit TOML (stdlib only)."""
from __future__ import annotations

import json
import tomllib
from collections.abc import Sequence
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


def render_config(existing: Config | None, *, service_user: str, hostname: str, tunnel_name: str, owner: str,
                  aliases: Sequence[str]) -> str:
    """Schema-2 config. Aliases = names only (+ their read_patterns kept from `existing`). NO secret and NO absolute state path: the tunnel credential,
    TOTP seed, oauth.db and audit log are relative = under the SERVICE USER's state dir. Validated before returning."""
    base: dict[str, Any] = existing.model_dump(mode="json", exclude_defaults=True, exclude_none=True) if existing else {}
    base["schema_version"] = 2
    base.setdefault("server", {})["service_user"] = service_user
    base["auth"] = {**base.get("auth", {}), "provider": "builtin"}
    base.setdefault("executor", {})["owner"] = owner
    base["tunnel"] = {**base.get("tunnel", {}), "provider": "cloudflare", "hostname": hostname, "name": tunnel_name,
                      "credentials_file": "tunnel-credentials.json"}
    old = base.get("aliases", {})
    base["aliases"] = {n: dict(old.get(n, {})) for n in aliases}
    text = to_toml(base)
    try:
        Config.model_validate(tomllib.loads(text))
    except Exception as e:  # pydantic ValidationError / TOMLDecodeError
        raise ConfigError(f"generated config is invalid: {type(e).__name__}") from e
    return text
