"""systemd user unit / launchd plist text."""
from __future__ import annotations

from pathlib import Path
from xml.sax.saxutils import escape

from csb.config.generators import header
from csb.config.loader import safe_token
from csb.config.schema import Config

LAUNCHD_LABEL = "csb.server"


def systemd_unit(cfg: Config, cfg_hash: str, *, exec_path: str, config_path: Path,
                 state_dir: Path) -> str:
    for v, n in ((exec_path, "exec_path"), (str(config_path), "config_path"), (str(state_dir), "state_dir")):
        safe_token(v, n)
    # The tunnel credential lives in the (read-write bound) state dir: no separate bind needed. /run/csb carries the executor socket.
    return "\n".join([
        header(cfg_hash), "[Unit]", "Description=csb MCP SSH bridge", "After=network-online.target", "",
        "[Service]", f"ExecStart={exec_path} serve --config {config_path}",
        "Restart=on-failure", "NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectHome=tmpfs",
        f"BindReadOnlyPaths={config_path}", f"BindPaths={state_dir}", f"BindPaths={Path(cfg.executor.socket_path).parent}", f"ReadWritePaths={state_dir}",
        "PrivateTmp=yes", "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX", "CapabilityBoundingSet=",
        "", "[Install]", "WantedBy=default.target", ""])


def launchd_plist(cfg: Config, cfg_hash: str, *, exec_path: str, config_path: Path,
                  state_dir: Path) -> str:
    args = "".join(f"\n    <string>{escape(a)}</string>"
                   for a in (exec_path, "serve", "--config", str(config_path)))
    return (f'<?xml version="1.0" encoding="UTF-8"?>\n{header(cfg_hash, "xml")}\n'
            '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
            '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0">\n<dict>\n'
            f"  <key>Label</key>\n  <string>{LAUNCHD_LABEL}</string>\n"
            f"  <key>ProgramArguments</key>\n  <array>{args}\n  </array>\n"
            "  <key>RunAtLoad</key>\n  <true/>\n  <key>KeepAlive</key>\n  <true/>\n"
            f"  <key>WorkingDirectory</key>\n  <string>{escape(str(state_dir))}</string>\n"
            "</dict>\n</plist>\n")
