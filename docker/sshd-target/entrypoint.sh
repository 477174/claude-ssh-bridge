#!/bin/sh
# Installs the bridge public key as a restricted, gate-only authorized_keys entry, then runs sshd.
# CSB_ALIAS (default web-1): alias name bound into tickets; host key published as /shared/host_key.<alias>.pub, ticket key read from /shared/ticket.<alias>.key.
# CSB_PUBKEY: public key line (else wait for /shared/csb_key.pub). CSB_FROM: optional from= pattern list.
set -eu
ALIAS="${CSB_ALIAS:-web-1}"
ssh-keygen -A >/dev/null
KEY="${CSB_PUBKEY:-}"
if [ -z "$KEY" ]; then
  i=0
  while [ ! -s /shared/csb_key.pub ]; do
    i=$((i + 1)); [ "$i" -gt 120 ] && { echo "no bridge key" >&2; exit 1; }
    sleep 1
  done
  KEY=$(cat /shared/csb_key.pub)
fi
PREFIX=""
[ -n "${CSB_FROM:-}" ] && PREFIX="from=\"${CSB_FROM}\","
printf '%srestrict,command="/usr/local/sbin/csb-gate" %s\n' "$PREFIX" "$KEY" > /home/deploy/.ssh/authorized_keys
chown deploy: /home/deploy/.ssh/authorized_keys && chmod 600 /home/deploy/.ssh/authorized_keys
# gate v2: ticket required (mode=enforce); key = the bridge's per-alias ticket key (e2e: handed over via /shared, like `csb target install`)
i=0
while [ ! -s "/shared/ticket.$ALIAS.key" ]; do
  i=$((i + 1)); [ "$i" -gt 120 ] && { echo "no ticket key" >&2; exit 1; }
  sleep 1
done
install -o deploy -g deploy -m 0600 "/shared/ticket.$ALIAS.key" /etc/csb/ticket.key
printf 'mode=enforce\nalias=%s\nhostkey_pub=/etc/ssh/ssh_host_ed25519_key.pub\nskew=5\ndeny=rm -rf /*\n' "$ALIAS" > /etc/csb/gate.conf
cp /etc/ssh/ssh_host_ed25519_key.pub "/shared/host_key.$ALIAS.pub" 2>/dev/null || true
[ "$ALIAS" = web-1 ] && cp /etc/ssh/ssh_host_ed25519_key.pub /shared/host_key.pub
exec /usr/sbin/sshd -D -e
