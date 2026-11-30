#!/bin/sh
# csb-gate: target-side forced command (authorized_keys command=). POSIX sh only.
# Wire format: SSH_ORIGINAL_COMMAND = "csb-gate v1 <hex(arg0)> <hex(arg1)> ..."
# After the fixed prefix only [0-9a-f ] is accepted, so args are never shell-interpreted. Ping = "csb-gate v1" (zero args).
# Modes: enforce (default written by `csb target install`): deny= ALWAYS enforced, read= informational; readonly: deny + only read= allowed; open: legacy alias of enforce.
# FAIL-CLOSED: a missing/unreadable gate.conf refuses everything (incl. ping).
set -eu
VERSION=1
CONF=${CSB_GATE_CONF:-/etc/csb/gate.conf}
MAX_CMD=65536

log() { logger -t csb-gate -- "$*" >/dev/null 2>&1 || :; }
die() { log "reject: $1"; printf 'csb-gate: %s\n' "$1" >&2; exit 126; }

mode=enforce
deny=""
read_pats=""
# FAIL-CLOSED: missing/unreadable gate.conf => refuse (`csb target install` always writes it)
# shellcheck disable=SC2015
[ -f "$CONF" ] && [ -r "$CONF" ] || die "missing or unreadable gate.conf"
while IFS= read -r line || [ -n "$line" ]; do
  case $line in
    ""|"#"*) ;;
    mode=enforce|mode=readonly|mode=open) mode=${line#mode=} ;;
    deny=?*) deny="$deny
${line#deny=}" ;;
    read=?*) read_pats="$read_pats
${line#read=}" ;;
    *) die "bad policy line" ;;
  esac
done < "$CONF"

cmd=${SSH_ORIGINAL_COMMAND-}
[ -n "$cmd" ] || die "no command"
[ "${#cmd}" -le "$MAX_CMD" ] || die "command too long"
case $cmd in
  "csb-gate v1") rest="" ;;
  "csb-gate v1 "*) rest=${cmd#"csb-gate v1 "} ;;
  *) die "bad wire format" ;;
esac
case $rest in
  *[!0-9a-f\ ]*) die "invalid characters (expected hex-encoded args)" ;;
esac

if [ -z "$rest" ]; then
  printf 'csb-gate ok %s\n' "$VERSION"
  exit 0
fi

# decode hex arg $1 -> variable dec (exact bytes; NUL rejected)
decode() {
  _h=$1
  [ $(( ${#_h} % 2 )) -eq 0 ] || die "odd-length hex"
  _esc=""
  while [ -n "$_h" ]; do
    _b=${_h%"${_h#??}"}
    _h=${_h#??}
    [ "$_b" != "00" ] || die "NUL in argument"
    _esc="$_esc\\$(printf '%03o' "0x$_b")"
  done
  # shellcheck disable=SC2059
  dec=$(printf "$_esc"; printf x)
  dec=${dec%x}
}

set -f
# shellcheck disable=SC2086
set -- $rest
n=$#
i=0
while [ "$i" -lt "$n" ]; do
  h=$1
  shift
  decode "$h"
  set -- "$@" "$dec"
  i=$((i + 1))
done

# matches "<patterns newline-separated>" "<string>"
matches() {
  while IFS= read -r _p; do
    [ -n "$_p" ] || continue
    # shellcheck disable=SC2254
    case $2 in $_p) return 0 ;; esac
  done <<EOF
$1
EOF
  return 1
}

joined="$*"
if matches "$deny" "$joined"; then die "denied by policy"; fi
if [ "$mode" = readonly ] && ! matches "$read_pats" "$joined"; then
  die "not permitted in readonly mode"
fi
log "exec: $(printf '%.200s' "$joined")"
exec "$@"
