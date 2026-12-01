"""cloudflared local ingress file. Disabled variant = catch-all only (kill switch)."""
from __future__ import annotations

from pathlib import Path

from csb.config.generators import header, quote
from csb.config.loader import expand, safe_token, state_path
from csb.config.schema import Config
from csb.errors import ConfigError

CATCH_ALL = "http_status:404"


def render(cfg: Config, cfg_hash: str, *, enabled: bool = True, state_dir: Path | None = None) -> str:
    t = cfg.tunnel
    if t.provider != "cloudflare":
        raise ConfigError("cloudflared ingress only for tunnel.provider=cloudflare")
    if not t.name:
        raise ConfigError("tunnel.name required to render cloudflared ingress")
    lines = [header(cfg_hash), f"tunnel: {quote(t.name)}"]
    if t.credentials_file:
        cred = state_path(t.credentials_file, state_dir) if state_dir is not None else expand(t.credentials_file)
        lines.append(f"credentials-file: {quote(str(cred))}")
    lines.append("ingress:")
    if enabled:
        safe_token(t.hostname, "tunnel.hostname")
        lines += [f"  - hostname: {quote(t.hostname)}",
                  f"    service: http://{cfg.server.bind_host}:{cfg.server.port}"]
    lines.append(f"  - service: {CATCH_ALL}")
    return "\n".join(lines) + "\n"
