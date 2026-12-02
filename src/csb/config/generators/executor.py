"""systemd units of the privileged executor (Amendment 13 §3.8): socket-activated, runs as the OWNER, sandboxed, no TCP listener."""
from __future__ import annotations

from pathlib import Path

from csb.config.generators import header
from csb.config.loader import safe_token
from csb.config.schema import EXECUTOR_AUDIT_PATH, EXECUTOR_STATE_PATH, Config

SOCKET_UNIT = "csb-executor.socket"
SERVICE_UNIT = "csb-executor.service"


def socket_unit(cfg: Config, cfg_hash: str, *, owner: str, service_user: str) -> str:
    for v, n in ((owner, "owner"), (service_user, "service_user"), (cfg.executor.socket_path, "executor.socket_path")):
        safe_token(v, n)
    return "\n".join([
        header(cfg_hash), "[Unit]", "Description=csb executor socket", "",
        "[Socket]", f"ListenStream={cfg.executor.socket_path}", f"SocketUser={owner}", f"SocketGroup={service_user}",
        "SocketMode=0660", "DirectoryMode=1770",
        # systemd creates the dir root:root; the service user (group) must reach it to bind control.sock
        f"ExecStartPost=/usr/bin/chgrp {service_user} {Path(cfg.executor.socket_path).parent}", f"Service={SERVICE_UNIT}", "",
        "[Install]", "WantedBy=sockets.target", ""])


def service_unit(cfg: Config, cfg_hash: str, *, owner: str, python_path: str) -> str:
    for v, n in ((owner, "owner"), (python_path, "python_path")):
        safe_token(v, n)
    rw = " ".join(str(Path(p).parent) for p in (EXECUTOR_STATE_PATH, EXECUTOR_AUDIT_PATH))
    return "\n".join([
        header(cfg_hash), "[Unit]", "Description=csb privileged SSH executor", f"Requires={SOCKET_UNIT}", f"After={SOCKET_UNIT}", "",
        "[Service]", f"User={owner}", f"ExecStart={python_path} -m csb.adapters.executor_server",
        "NoNewPrivileges=yes", "ProtectSystem=strict", f"ReadWritePaths={rw}",
        "StateDirectory=csb-executor", "LogsDirectory=csb",
        "ProtectKernelTunables=yes", "ProtectKernelModules=yes", "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
        "PrivateTmp=yes", "CapabilityBoundingSet=", "LockPersonality=yes", ""])
