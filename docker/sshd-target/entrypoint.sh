#!/bin/sh
# Installs the bridge public key as a restricted, gate-only authorized_keys entry, then runs sshd.
# CSB_PUBKEY: public key line (else wait for /shared/csb_key.pub). CSB_FROM: optional from= pattern list.
set -eu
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
cp /etc/ssh/ssh_host_ed25519_key.pub /shared/host_key.pub 2>/dev/null || true
exec /usr/sbin/sshd -D -e
