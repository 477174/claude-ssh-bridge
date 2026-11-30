"""`TargetInstaller` adapter: installs csb-gate + restricted authorized_keys block over the USER'S EXISTING ssh access.
Idempotent (marker block), reversible (uninstall), authorized_keys backed up before every edit, explicit confirmation."""
from __future__ import annotations

import logging
import re
import secrets
import shlex
from collections.abc import Awaitable, Callable, Collection, Mapping
from typing import Any

from csb.adapters.ssh_openssh import ALIAS_RE, run_capped
from csb.config.schema import GATE_CONF_PATH, GATE_PATH, AliasCfg
from csb.errors import AliasNotAllowedError, TargetInstallError, UserAbortError

log = logging.getLogger(__name__)
_USER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,31}$")
_VIA_RE = re.compile(r"^[A-Za-z0-9_.@:-]{1,128}$")
_TIMEOUT_S = 60
_MAX_OUT = 65536

# Runs as root (directly or via `sudo -n`) with positional args: action alias user.
# stdin = this script; payload arrives via env-free heredocs embedded below.
_SCRIPT = r'''
set -eu
ACTION=$1; ALIAS=$2; TUSER=$3; GATE=$4; CONF=$5
BEGIN="# BEGIN csb-bridge $ALIAS"; END="# END csb-bridge $ALIAS"
HOME_DIR=$(getent passwd "$TUSER" 2>/dev/null | cut -d: -f6 || true)
[ -n "$HOME_DIR" ] || HOME_DIR=$(eval "printf %s ~$TUSER")
[ -d "$HOME_DIR" ] || { echo "no home for $TUSER" >&2; exit 3; }
AK="$HOME_DIR/.ssh/authorized_keys"
strip_block() { awk -v b="$BEGIN" -v e="$END" '$0==b{s=1;next} $0==e{s=0;next} !s' "$1"; }
backup() { [ -f "$AK" ] && cp -p "$AK" "$AK.csb-bak.$(date +%Y%m%d%H%M%S)" || true; }
write_ak() {
  tmp=$(mktemp "$AK.csb-tmp.XXXXXX")
  cat > "$tmp"
  chmod 600 "$tmp"
  chown "$(stat -c %u:%g "$HOME_DIR" 2>/dev/null || stat -f %u:%g "$HOME_DIR")" "$tmp" 2>/dev/null || true
  mv "$tmp" "$AK"
}
case "$ACTION" in
install)
  mkdir -p "$HOME_DIR/.ssh"; chmod 700 "$HOME_DIR/.ssh"
  [ -f "$AK" ] || : > "$AK"
  backup
  { strip_block "$AK"; printf '%s\n' "$BEGIN"; cat "$KEYFILE"; printf '%s\n' "$END"; } | write_ak
  d=$(dirname "$GATE"); mkdir -p "$d"
  tmpg=$(mktemp "$GATE.csb-tmp.XXXXXX"); cat "$GATEFILE" > "$tmpg"
  chmod 755 "$tmpg"; chown 0:0 "$tmpg" 2>/dev/null || true; mv "$tmpg" "$GATE"
  # gate.conf is ALWAYS written: the gate is fail-closed (missing gate.conf => refuse)
  mkdir -p "$(dirname "$CONF")"
  tmpc=$(mktemp "$CONF.csb-tmp.XXXXXX"); cat "$CONFFILE" > "$tmpc"
  chmod 644 "$tmpc"; chown 0:0 "$tmpc" 2>/dev/null || true; mv "$tmpc" "$CONF"
  echo "installed"
  ;;
uninstall)
  if [ -f "$AK" ]; then
    backup
    strip_block "$AK" | write_ak
    if ! grep -q '^# BEGIN csb-bridge ' "$AK"; then rm -f "$GATE" "$CONF"; fi
  fi
  echo "uninstalled"
  ;;
status)
  if [ -f "$AK" ] && grep -qxF "$BEGIN" "$AK"; then echo "key_installed=1"; else echo "key_installed=0"; fi
  if [ -f "$CONF" ]; then echo "conf_installed=1"; else echo "conf_installed=0"; fi
  if [ -x "$GATE" ]; then echo "gate_installed=1"; echo "gate_sha256=$(sha256sum "$GATE" 2>/dev/null | cut -d' ' -f1 || shasum -a 256 "$GATE" | cut -d' ' -f1)"; else echo "gate_installed=0"; fi
  ;;
*) echo "bad action" >&2; exit 2;;
esac
'''


def _heredoc(var: str, tag: str, text: str) -> str:
    if tag in text:
        raise TargetInstallError("heredoc tag collision")
    return f"{var}=$(mktemp)\ncat > \"${var}\" <<'{tag}'\n{text}\n{tag}\n"


Confirm = Callable[[str], Awaitable[bool]]


class OpenSshTargetInstaller:
    """confirm(plan_text) MUST show the user the plan and return True only on explicit consent (no default-yes).
    allow_any_source: aliases opted out of mandatory `from=` (composition passes {a for a, c in cfg.aliases.items() if c.allow_any_source}); warns."""

    def __init__(
        self,
        aliases: Mapping[str, AliasCfg],
        confirm: Confirm,
        *,
        ssh_bin: str = "ssh",
        allow_any_source: Collection[str] = (),
    ) -> None:
        self._aliases = aliases
        self._confirm = confirm
        self._ssh_bin = ssh_bin
        self._any = frozenset(allow_any_source)

    def _target(self, alias: str, via: str) -> AliasCfg:
        if not ALIAS_RE.fullmatch(alias) or alias not in self._aliases:
            raise AliasNotAllowedError(f"alias not allowed: {alias!r}")
        if not _VIA_RE.fullmatch(via) or via.startswith("-"):
            raise TargetInstallError("invalid via ssh alias")
        cfg = self._aliases[alias]
        if not _USER_RE.fullmatch(cfg.user):
            raise TargetInstallError("invalid target user")
        return cfg

    def _validate_line(self, alias: str, line: str) -> str:
        line = line.strip()
        if "\n" in line or "\r" in line or "\0" in line or not line:
            raise TargetInstallError("authorized line must be a single line")
        if "restrict" not in line or f'command="{GATE_PATH}"' not in line:
            raise TargetInstallError("authorized line must carry restrict and the csb-gate command")
        if 'from="' not in line:
            if alias not in self._any:
                raise TargetInstallError("authorized line lacks from=; set egress_cidrs or allow_any_source for this target")
            log.warning("target %s: installing key WITHOUT from= restriction (allow_any_source)", alias)
        return line

    def _remote(self, action: str, alias: str, user: str) -> str:
        args = shlex.join([action, alias, user, GATE_PATH, GATE_CONF_PATH])
        return f'if [ "$(id -u)" = 0 ]; then exec sh -s -- {args}; else exec sudo -n sh -s -- {args}; fi'

    def _argv(self, via: str, remote: str) -> list[str]:
        # User's own ssh config/access (not the bridge key). BatchMode: never prompt from a non-tty.
        return [self._ssh_bin, "-a", "-x", "-T", "-o", "BatchMode=yes", "-o", "ClearAllForwardings=yes", via, "--", remote]

    async def _exec(self, via: str, remote: str, script: str) -> str:
        rc, out, err, _, _ = await run_capped(
            self._argv(via, remote), timeout_s=_TIMEOUT_S, max_bytes=_MAX_OUT, stdin_data=script.encode()
        )
        if rc != 0:
            raise TargetInstallError(f"remote step failed (rc={rc}): {err.decode(errors='replace').strip()[-400:]}")
        return out.decode(errors="replace")

    def plan(self, alias: str, gate_script: str, authorized_line: str, gate_conf: str, *, via_user_ssh: str) -> str:
        """Human-readable plan (also what `--dry-run` prints)."""
        cfg = self._target(alias, via_user_ssh)
        line = self._validate_line(alias, authorized_line)
        return (
            f"via ssh alias: {via_user_ssh}\n"
            f"1. back up ~{cfg.user}/.ssh/authorized_keys (authorized_keys.csb-bak.<ts>)\n"
            f"2. replace marker block '# BEGIN csb-bridge {alias}' with:\n   {line}\n"
            f"3. install csb-gate ({len(gate_script)} bytes) to {GATE_PATH} (root, 0755)\n"
            f"4. write gate policy ({len(gate_conf)} bytes) to {GATE_CONF_PATH} (gate refuses to run without it)\n"
            f"remote runs as root (or `sudo -n`); reversible with uninstall."
        )

    def _script(self, action: str, gate_script: str = "", line: str = "", gate_conf: str = "") -> str:
        tag = "CSB_" + secrets.token_hex(8)
        pre = ""
        if action == "install":
            pre = "trap 'rm -f \"$KEYFILE\" \"$GATEFILE\" \"$CONFFILE\"' EXIT\n" + _heredoc("KEYFILE", tag + "_K", line) + _heredoc("GATEFILE", tag + "_G", gate_script) + _heredoc("CONFFILE", tag + "_C", gate_conf)
        return pre + _SCRIPT

    async def install(self, alias: str, gate_script: str, authorized_line: str, gate_conf: str, *, via_user_ssh: str) -> None:
        cfg = self._target(alias, via_user_ssh)
        line = self._validate_line(alias, authorized_line)
        if not gate_conf.strip():
            raise TargetInstallError("gate_conf must not be empty (gate is fail-closed)")
        if not await self._confirm(self.plan(alias, gate_script, authorized_line, gate_conf, via_user_ssh=via_user_ssh)):
            raise UserAbortError("target install not confirmed")
        await self._exec(via_user_ssh, self._remote("install", alias, cfg.user), self._script("install", gate_script, line, gate_conf))

    async def uninstall(self, alias: str, *, via_user_ssh: str) -> None:
        cfg = self._target(alias, via_user_ssh)
        if not await self._confirm(f"via {via_user_ssh}: remove csb-bridge block for {alias} from ~{cfg.user}/.ssh/authorized_keys (backup first); remove {GATE_PATH} if no other csb block remains"):
            raise UserAbortError("target uninstall not confirmed")
        await self._exec(via_user_ssh, self._remote("uninstall", alias, cfg.user), self._script("uninstall"))

    async def status(self, alias: str, *, via_user_ssh: str) -> Mapping[str, Any]:
        """{"installed": bool (key block + gate + gate.conf present), key_installed, conf_installed, gate_installed, gate_sha256?}"""
        cfg = self._target(alias, via_user_ssh)
        out = await self._exec(via_user_ssh, self._remote("status", alias, cfg.user), self._script("status"))
        res: dict[str, Any] = {}
        for ln in out.splitlines():
            k, sep, v = ln.partition("=")
            if sep:
                res[k] = v == "1" if k.endswith("_installed") else v
        res["installed"] = bool(res.get("key_installed") and res.get("gate_installed") and res.get("conf_installed"))
        return res
