#!/bin/sh
# authorized_keys = the owner's own lines (comments, blank lines, another key, odd spacing) with an old csb block in the middle.
# /shared/legacy.expected = the same file WITHOUT the block, built here independently of csb; /shared/legacy.probe -> /shared/legacy.after.
set -eu
ssh-keygen -A >/dev/null
cp /etc/ssh/ssh_host_ed25519_key.pub /shared/host_key.legacy.pub; chmod 644 /shared/host_key.legacy.pub
i=0; while [ ! -s /shared/owner_key.pub ]; do i=$((i+1)); [ "$i" -gt 120 ] && { echo "no owner key" >&2; exit 1; }; sleep 1; done
OWNER=$(cat /shared/owner_key.pub)
KEEP1="# my own notes   (do not touch)"
KEEP2="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOtherPersonKeyOtherPersonKeyOtherPersonKey1 colleague@laptop"
{
  printf '%s\n' "$KEEP1"
  printf '%s\n' "$OWNER"
  printf '\n'
  printf '%s\n' "# BEGIN csb-bridge web-old"
  printf '%s\n' 'from="198.51.100.10",restrict,command="/usr/local/sbin/csb-gate" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBridgeKeyBridgeKeyBridgeKeyBridgeKeyBridge01 csb-bridge'
  printf '%s\n' "# END csb-bridge web-old"
  printf '%s\n' "$KEEP2"
  printf 'restrict,command="/bin/true" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAnotherAnotherAnotherAnotherAnotherAnother02 backup  \n'
} > /root/.ssh/authorized_keys
chmod 600 /root/.ssh/authorized_keys
grep -v -e '^# BEGIN csb-bridge' -e 'csb-gate' -e '^# END csb-bridge' /root/.ssh/authorized_keys > /shared/legacy.expected
chmod 644 /shared/legacy.expected
(while :; do
  if [ -e /shared/legacy.probe ]; then
    { sha256sum < /root/.ssh/authorized_keys
      for p in /usr/local/sbin/csb-gate /etc/csb/gate.conf /etc/csb/ticket.key /var/lib/csb/nonces; do [ -e "$p" ] && echo "PRESENT $p" || echo "absent $p"; done
      # shellcheck disable=SC2012
      ls /root/.ssh | sort; } > /shared/legacy.after
    cp /root/.ssh/authorized_keys /shared/legacy.ak.after; chmod 644 /shared/legacy.after /shared/legacy.ak.after; rm -f /shared/legacy.probe
  fi
  sleep 0.5
done) &
exec /usr/sbin/sshd -D -e
