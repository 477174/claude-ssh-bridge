#!/bin/sh
# Publishes the host key, trusts the owner's key (published by setup-sim) as deploy's ordinary login, runs sshd.
set -eu
ssh-keygen -A >/dev/null
cp /etc/ssh/ssh_host_ed25519_key.pub /shared/host_key.admin.pub; chmod 644 /shared/host_key.admin.pub
i=0; while [ ! -s /shared/admin_key.pub ]; do i=$((i+1)); [ "$i" -gt 120 ] && { echo "no owner key" >&2; exit 1; }; sleep 1; done
install -o deploy -g deploy -m 0600 /shared/admin_key.pub /home/deploy/.ssh/authorized_keys
exec /usr/sbin/sshd -D -e
