"""ssh_config fragment used with `ssh -F` (never Include the user's config). S5."""
from __future__ import annotations

from csb.config.generators import header, quote
from csb.config.loader import expand, safe_token, validate_semantics
from csb.config.schema import Config

_COMMON = (
    ("IdentitiesOnly", "yes"), ("StrictHostKeyChecking", "yes"),
    ("GlobalKnownHostsFile", "/dev/null"), ("UpdateHostKeys", "no"), ("BatchMode", "yes"),
    ("ForwardAgent", "no"), ("ClearAllForwardings", "yes"), ("ForwardX11", "no"),
    ("PermitLocalCommand", "no"),
)


def render(cfg: Config, cfg_hash: str) -> str:
    validate_semantics(cfg)
    key = quote(str(expand(cfg.ssh.key_path)))
    kh = quote(str(expand(cfg.ssh.known_hosts_path)))
    out = [header(cfg_hash), ""]
    for name in sorted(cfg.aliases):
        a = cfg.aliases[name]
        out += [f"Host {safe_token(name, 'alias')}", f"    HostName {a.host}", f"    User {a.user}",
                f"    Port {a.port}"]
        if a.proxy_jump:
            out.append(f"    ProxyJump {a.proxy_jump}")
        out.append("")
    out += ["Host *", f"    IdentityFile {key}", f"    UserKnownHostsFile {kh}",
            f"    ConnectTimeout {cfg.ssh.connect_timeout_s}"]
    out += [f"    {k} {v}" for k, v in _COMMON]
    return "\n".join(out) + "\n"
