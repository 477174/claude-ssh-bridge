#!/bin/sh
# Trusts the owner key (the one the owner already uses for this server; published by the host container) and serves. Writes a hash of the
# files a csb install could touch to /shared/target.state on request (touch /shared/target.probe) so the e2e can prove they never changed.
set -eu
ssh-keygen -A >/dev/null
cp /etc/ssh/ssh_host_ed25519_key.pub /shared/host_key.pub; chmod 644 /shared/host_key.pub
i=0; while [ ! -s /shared/owner_key.pub ]; do i=$((i+1)); [ "$i" -gt 120 ] && { echo "no owner key" >&2; exit 1; }; sleep 1; done
install -o deploy -g deploy -m 0600 /shared/owner_key.pub /home/deploy/.ssh/authorized_keys
state() {
  # shellcheck disable=SC2012
  { sha256sum /home/deploy/.ssh/authorized_keys /etc/ssh/sshd_config /etc/passwd; ls -A /home/deploy/.ssh | sort
    cat /etc/ssh/sshd_config.d/*.conf | sha256sum
    for p in /etc/csb /var/lib/csb /usr/local/sbin/csb-gate /usr/local/bin/csb; do [ -e "$p" ] && echo "PRESENT $p" || echo "absent $p"; done
    find / -xdev \( -path /proc -o -path /sys -o -path /shared -o -path /dev -o -path /run \) -prune -o -iname '*csb*' -print | sort; } > "$1"
}
state /shared/target.state.before; chmod 644 /shared/target.state.before
(while :; do
  if [ -e /shared/target.probe ]; then state /shared/target.state.after; chmod 644 /shared/target.state.after; rm -f /shared/target.probe; fi
  sleep 0.5
done) &
exec /usr/sbin/sshd -D -e
