"""Drift detection: regenerate in memory, compare bytes (§8.3). `apply` is the only writer."""
from __future__ import annotations

from pathlib import Path

from csb.config.generators import cloudflared, known_hosts, ssh_config
from csb.config.loader import config_hash, expand
from csb.config.schema import Config
from csb.config.store import atomic_write
from csb.errors import ConfigDriftError

ARTEFACT_MODE = 0o640


def expected_artefacts(cfg: Config, state_dir: Path, *, ingress_enabled: bool = True) -> dict[Path, str]:
    h = config_hash(cfg)
    out = {state_dir / "ssh" / "config": ssh_config.render(cfg, h),
           expand(cfg.ssh.known_hosts_path): known_hosts.render({n: known_hosts.from_alias(a) for n, a in cfg.aliases.items()}, h)}
    if cfg.tunnel.provider == "cloudflare":
        out[state_dir / "cloudflared.yml"] = cloudflared.render(cfg, h, enabled=ingress_enabled)
    return out


def detect_drift(cfg: Config, state_dir: Path, *, ingress_enabled: bool = True) -> list[str]:
    """Names (paths) of artefacts missing or differing from the regenerated content."""
    bad: list[str] = []
    for p, text in expected_artefacts(cfg, state_dir, ingress_enabled=ingress_enabled).items():
        try:
            if p.read_bytes() != text.encode("utf-8"):
                bad.append(str(p))
        except OSError:
            bad.append(str(p))
    return bad


def check_drift(cfg: Config, state_dir: Path, *, ingress_enabled: bool = True) -> None:
    bad = detect_drift(cfg, state_dir, ingress_enabled=ingress_enabled)
    if bad:
        raise ConfigDriftError("generated artefacts differ from config.toml: " + ", ".join(bad),
                               artefacts=bad)


def apply(cfg: Config, state_dir: Path, *, ingress_enabled: bool = True, dry_run: bool = False) -> list[str]:
    """Write drifted artefacts; return the list written (or that would be written)."""
    changed = detect_drift(cfg, state_dir, ingress_enabled=ingress_enabled)
    if not dry_run:
        for p, text in expected_artefacts(cfg, state_dir, ingress_enabled=ingress_enabled).items():
            if str(p) in changed:
                atomic_write(p, text, ARTEFACT_MODE)
    return changed
