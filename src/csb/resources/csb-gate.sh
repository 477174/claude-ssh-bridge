#!/bin/sh
# csb-gate v2: target-side forced command (authorized_keys command=). POSIX sh + printf + sha256sum only.
# Wire: SSH_ORIGINAL_COMMAND = "csb-gate v2 ping" | "csb-gate v2 <ticket> <hex(arg0)> [<hex(argN)>...]"
#   ticket = <iat>-<exp>-<nonce32>-<reqhash64>-<mac64> ; mac = HMAC-SHA256(unhex(ticket.key), canonical msg) (docs/CONTRACT-AMENDMENT-7.md §1).
# Order (first failure => exit 126): conf -> v1 refused -> ping -> v2 prefix -> charset -> ticket shape -> key -> MAC -> clock -> nonce (mkdir) -> GC/cap -> deny -> log -> exec.
# FAIL-CLOSED: missing/unreadable gate.conf or ticket.key refuses everything. Logs never contain args or ticket data.
set -eu
VERSION=2
CONF=/etc/csb/gate.conf
KEYFILE=/etc/csb/ticket.key
NONCE_DIR=/var/lib/csb/nonces
MAX_CMD=65536
MAX_NONCES=10000
NOW_OVERRIDE=""
# test hooks: honoured ONLY with CSB_GATE_TEST=1 and when not started by sshd
if [ "${CSB_GATE_TEST-}" = 1 ] && [ -z "${SSH_CONNECTION-}" ]; then
  CONF=${CSB_GATE_CONF:-$CONF}
  KEYFILE=${CSB_GATE_KEY:-$KEYFILE}
  NONCE_DIR=${CSB_GATE_NONCE_DIR:-$NONCE_DIR}
  NOW_OVERRIDE=${CSB_GATE_NOW-}
fi
NL='
'

log() { logger -t csb-gate -- "$*" >/dev/null 2>&1 || :; }
die() { log "reject: $1"; printf 'csb-gate: %s\n' "$1" >&2; exit 126; }
now() { if [ -n "$NOW_OVERRIDE" ]; then printf '%s' "$NOW_OVERRIDE"; else date +%s; fi; }
isnum() { case $1 in ""|*[!0-9]*|0*) return 1 ;; esac; [ "${#1}" -le 12 ]; }
ishex() { case $1 in ""|*[!0-9a-f]*) return 1 ;; esac; }
key_present() { [ -f "$KEYFILE" ] && [ -r "$KEYFILE" ] && [ -s "$KEYFILE" ]; }

mode=enforce
alias_name=""
hostkey_pub=/etc/ssh/ssh_host_ed25519_key.pub
skew=5
deny=""
read_pats=""
# shellcheck disable=SC2015
[ -f "$CONF" ] && [ -r "$CONF" ] || die "missing or unreadable gate.conf"
while IFS= read -r line || [ -n "$line" ]; do
  case $line in
    ""|"#"*) ;;
    mode=enforce|mode=readonly) mode=${line#mode=} ;;
    mode=*) die "unsupported mode" ;;
    alias=?*) alias_name=${line#alias=} ;;
    hostkey_pub=?*) hostkey_pub=${line#hostkey_pub=} ;;
    skew=*) skew=${line#skew=}; [ "$skew" = 0 ] || isnum "$skew" || die "bad skew" ;;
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
  "csb-gate v1"|"csb-gate v1 "*) die "v1 unsupported" ;;
  "csb-gate v2 ping")
    if key_present; then k=yes; else k=no; fi
    printf 'csb-gate ok %s %s %s\n' "$VERSION" "$(now)" "$k"
    exit 0 ;;
  "csb-gate v2 "*) rest=${cmd#"csb-gate v2 "} ;;
  *) die "bad wire format" ;;
esac
case $rest in
  *[!0-9a-f\ -]*) die "invalid characters (expected hex)" ;;
  *"  "*|*" ") die "bad ticket" ;;
esac

# ticket shape
case $rest in *" "*) ticket=${rest%% *}; args=${rest#*" "} ;; *) ticket=$rest; args="" ;; esac
iat=""; exp=""; nonce=""; reqhash=""; mac=""; extra=""
IFS=- read -r iat exp nonce reqhash mac extra <<EOF
$ticket
EOF
[ -z "$extra" ] && [ -n "$mac" ] || die "bad ticket"
isnum "$iat" && isnum "$exp" && ishex "$nonce" && ishex "$reqhash" && ishex "$mac" || die "bad ticket"
[ "${#nonce}" -eq 32 ] && [ "${#reqhash}" -eq 64 ] && [ "${#mac}" -eq 64 ] || die "bad ticket"
ttl=$((exp - iat))
[ "$ttl" -ge 1 ] && [ "$ttl" -le 60 ] || die "ttl"
[ -n "$args" ] || die "bad ticket"
[ -n "$alias_name" ] || die "gate.conf lacks alias"

# key
key_present || die "no ticket key"
key=""
read -r key < "$KEYFILE" || :
{ [ "${#key}" -eq 64 ] && ishex "$key"; } || die "bad ticket key"

# host key fingerprint = sha256("<type> <base64>")
[ -r "$hostkey_pub" ] || die "host key unreadable"
hk_type=""; hk_b64=""
read -r hk_type hk_b64 _ < "$hostkey_pub" || :
{ [ -n "$hk_type" ] && [ -n "$hk_b64" ]; } || die "host key unreadable"
set -- $(printf '%s' "$hk_type $hk_b64" | sha256sum)
hostkey_fp=$1

# HMAC-SHA256 (key 32 bytes < 64-byte block => no key hashing); pads are printf octal-escape strings (bytes may be NUL: only ever piped).
ipad=""; opad=""
k=$key
while [ -n "$k" ]; do
  b=${k%"${k#??}"}
  k=${k#??}
  v=$((0x$b))
  ipad="$ipad\\$(printf '%03o' $((v ^ 54)))"
  opad="$opad\\$(printf '%03o' $((v ^ 92)))"
done
i=0
while [ "$i" -lt 32 ]; do ipad="$ipad\\066"; opad="$opad\\134"; i=$((i + 1)); done
msg="csb-ticket${NL}v2${NL}${alias_name}${NL}${hostkey_fp}${NL}${args}${NL}${reqhash}${NL}${nonce}${NL}${iat}${NL}${exp}"
# shellcheck disable=SC2059,SC2046
set -- $({ printf "$ipad"; printf '%s' "$msg"; } | sha256sum)
inner=$1
esc=""
while [ -n "$inner" ]; do
  b=${inner%"${inner#??}"}
  inner=${inner#??}
  esc="$esc\\$(printf '%03o' "0x$b")"
done
# shellcheck disable=SC2059,SC2046
set -- $({ printf "$opad"; printf "$esc"; } | sha256sum)
[ "$1" = "$mac" ] || die "bad mac"

# clock (gate's own)
t=$(now)
[ "$t" -ge $((iat - skew)) ] || die "not yet valid"
[ "$t" -le $((exp + skew)) ] || die "expired"

# single use (mkdir is atomic: one winner), then GC (name-based) + cap
[ -d "$NONCE_DIR" ] || die "nonce store missing"
mkdir "$NONCE_DIR/$exp-$nonce" 2>/dev/null || die "replay"
count=0
set +f
for d in "$NONCE_DIR"/*; do
  [ -d "$d" ] || continue
  nm=${d##*/}
  e=${nm%%-*}
  case $e in ""|*[!0-9]*) continue ;; esac
  if [ $((e + 300)) -lt "$t" ]; then rmdir "$d" 2>/dev/null || :; else count=$((count + 1)); fi
done
set -f
[ "$count" -le "$MAX_NONCES" ] || die "nonce store full"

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

# shellcheck disable=SC2086
set -- $args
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
hh=$(printf '%s' "$joined" | sha256sum)
log "exec: argv0=$(printf '%.64s' "$1") sha256=$(printf '%.12s' "$hh")"
exec "$@"
